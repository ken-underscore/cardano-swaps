use aiken/primitive/bytearray
use aiken/collection/dict
use aiken/interval.{Interval,IntervalBound,Finite}
use aiken/collection/list
use aiken/collection/pairs
use aiken/option.{is_some}
use aiken/primitive/string.{concat}
use cardano/transaction.{ValidityRange,Datum,InlineDatum,Output,OutputReference} as tx
use cardano/address.{
  Address,
  Script,
  }
use aiken/crypto.{ScriptHash}
use cardano/assets.{PolicyId,AssetName,Value}

use cardano_swaps/common/types.{app_name,Rational} as common_types
use cardano_swaps/common/utils.{
  error_if_false,
  trace_if_false,
  } as common_utils
use cardano_swaps/n_way_swap/types.{
  SwapDatum, Offer, Ask
  } as n_way_types

// This parses the datums attached to target UTxOs. It will fail with an error unless
// the datum is an inline SwapDatum.
fn parse_datum(raw_datum: Datum) -> SwapDatum {
  when raw_datum is {
    InlineDatum(d) -> {
      expect swap_datum: SwapDatum = d
      swap_datum
    }
    _ -> error @"All swap datums must be inline datums"
  }
}

// Get the time from the tx's invalid-hereafter setting. The invalid-hereafter setting is used for
// expiration times since it guarantees that the specified time has NOT passed yet; the transaction
// would fail otherwise. By having users set the invalid-hereafter to the closest expiration time,
// users can assert to the plutus script that the expiration indeed has not passed. This returns an
// Option in case the expiration is not actually used.
pub fn get_upper_bound(val_range: ValidityRange) -> Option<Int> {
  when val_range is {
    Interval{upper_bound: IntervalBound{bound_type: Finite(x), ..}, ..} -> Some(x)
    _ -> None
  }
}

// Create the asset name for the beacon by hashing the combination of the policy id and asset name
// for the asset. It uses the sha2_256 hash algorithm.
pub fn generate_asset_beacon(policy_id: PolicyId, asset_name: AssetName) -> AssetName {
  crypto.sha2_256(
    bytearray.concat( policy_id, asset_name )
  )
}

// This is used to check that the value of Swap UTxOs are correct. It will crash the script if any
// Swap UTxOs are malformed.
fn valid_swap_value(
  val: Value,
  beacon_id: PolicyId,
  price_graph: Pairs<AssetName, Offer>
) -> Bool {
  // Check the beacons.
  let beacons = assets.tokens(val, beacon_id)

  // price_graph keys (beacon names) must be in ascending order, just like in val
  let utxo_beacon_count = dict.foldl(beacons, 0, fn(actual_beacon, n, index) {
    /// Error: UTxO beacons don't match price_graph
    expect Some(Pair(expected_beacon, _)) = list.at(price_graph, index)

    /// Error: There must be exactly 1 of each beacon
    expect n == 1

    /// Error: UTxO beacons don't match price_graph
    expect expected_beacon == actual_beacon

    index + 1
  })

  /// Error: UTxO and price_graph must have the same number of beacons
  expect list.length(price_graph) == utxo_beacon_count

  // Count beacon associated assets present in val
  let allowed_asset_count = pairs.foldl(
    price_graph, 
    0, 
    fn(_k, Offer{asset_id, asset_name, ..}, count) {
      // Ada must be present, we count it later to avoid possibly double counting it here
      if asset_id != assets.ada_policy_id && 
      assets.quantity_of(val, asset_id, asset_name) > 0 {
        count + 1
      } else {
        count
      }
    }
  )

  // This is the count of verified assets that are allowed to be on the UTxO, the + 1 is Ada
  let expected_asset_total = utxo_beacon_count + allowed_asset_count + 1

  // This is the count of all assets on the UTxO
  let val_asset_count = assets.to_dict(val)
    |> dict.foldl(0, fn(_k, assets, count) {
      count + dict.size(assets)
    })
  
  // The UTxO should only contain beacons, assets associated with beacons, and Ada
  trace_if_false(
    @"No extraneous assets allowed in the UTxO",
    val_asset_count == expected_asset_total
  )
}

// This checks the datum and calls valid_swap_value to check the value.
fn valid_swap_output(
  beacon_id: PolicyId,
  output_value: Value,
  output_datum: Datum,
  invalid_hereafter: Option<Int>,
) -> Bool {
  let SwapDatum {
    beacon_id: beacon_id_,
    price_graph: price_graph_,
    expiration: expiration_,
    ..
  } = parse_datum(output_datum)

  // Check if output assets are valid
  expect True = 
    valid_swap_value(
      output_value,
      beacon_id,
      price_graph_
    )

  // The order must not be expired. If the order does not have a set expiration, this check
  // can be skipped. There is no need for invalid-hereafter if the order does not expire. If an
  // expiration is set, it must fall on a 1-min interval. invalid-hereafter is used to prove to the
  // smart contract that the expiration time has not passed.
  expect True = when (expiration_,invalid_hereafter) is {
    (None,_) -> True
    (Some(expir),Some(hereafter)) -> 
      error_if_false(@"Expiration must be >= invalid-hereafter", hereafter <= expir) &&
      error_if_false(@"Must use 1-min expiration intervals", expir % 60000 == 0)
    (Some(_),None) -> error "invalid-hereafter required but not set"
  }

  // The beacon_id must be the policy id of the beacon policy.
  trace_if_false( @"Wrong beacon_id", beacon_id == beacon_id_ ) &&

  // Check price_graph to ensure beacon names and prices are valid
  pairs.foldl(
    price_graph_, 
    True, 
    fn(beacon_name, Offer{asset_id, asset_name, asks}, acc) {
      /// Error: Asset price numerators and denominators cannot be 0
      expect True = pairs.foldl(asks, True, fn(_, Ask{price, ..}, acc) {
        price.numerator > 0 && price.denominator > 0 && acc
      })

      trace_if_false(
        @"Wrong beacon name for associated asset",
        beacon_name == generate_asset_beacon(asset_id, asset_name)
      ) && acc
    })
}

// Check if the beacons are locked at the proper address and the UTxO is configured properly.
// This function will return `True` or `False`. It uses `app_name` in the error message to generate
// a unique beacon policy for testing. 
pub fn beacon_destination_check(
  dapp_hash: ScriptHash,
  beacon_id: PolicyId,
  invalid_hereafter: Option<Int>,
  outputs: List<Output>
) -> Bool {
  // Checks:
  // 1) The beacons must go to an address protected by the DApp validator script.
  // 2) The beacons must go to an address using a valid staking credential.
  // 3) The UTxOs with the beacons must have the proper value:
  //      a) The number of beacons on the UTxO must match the number of beacons on the datum price_graph.
  //      b) The beacons must correspond to the beacons in the datum price_graph.
  //      c) There must be exactly 1 of each beacon.
  //      e) No extraneous assets are in the UTxO.
  // 4) The beacons must be stored with the proper inline `SwapDatum`:
  //      a) `beacon_id` == this policy id.
  //      b) `price_graph` == all assets must have a non-zero trading price with all other assets and correct beacon names
  //      c) `expiration` >= invalid-hereafter if expiration used

  // A function to map over the list of outputs.
  let foo = fn (out: Output, acc: Bool) {
    // Extract out the output's information.
    let Output{
      address: Address{payment_credential: pay, stake_credential: stake}, 
      value: val, 
      datum: d, 
      ..
    } = out

    // Get the beacons in this UTxO and save it as a list for pattern matching.
    let beacon_list = assets.tokens(val,beacon_id) |> dict.to_pairs()

    when beacon_list is {
      // If beacons are not present, this output can be ignored.
      [] -> acc

      // The UTxO has beacons
      [_, ..] -> {
        // All previous outputs must be valid.
        acc &&

        // The output must be at a DApp address with staking. Uses `app_name` in 
        // the error message.
        trace_if_false( 
          concat(@"Beacon must go to a ", app_name) |> concat(_,@" DApp address with staking"),
          pay == Script(dapp_hash) && is_some(stake)
        ) &&

        // The output must be properly configured. This has its own trace messages.
        valid_swap_output(beacon_id,val,d,invalid_hereafter)
      }
    }
  }

  // Map over the list. This will only return True if all the outputs are valid.
  list.foldl( outputs, True, foo )
}

// This is a recursive function that will terminate when the corresponding output is found or when
// no corresponding output is found. When no corresponding output is found, the function will throw
// an error. It looks for the required datum first to minimize the number of checks needed.
fn swap_output_value(
  swap_addr: Address,
  beacon_id: PolicyId,
  price_graph: Pairs<AssetName, Offer>,
  req_datum: Datum,
  outputs: List<Output>
) -> Value {
  when outputs is {
    [] -> error @"Corresponding swap output not found"
    [output, ..rest] -> {
      // Requirements for a valid corresponding output:
      // 1) The output is to the same swap address where the input originates.
      // 2) The output has exactly one of each of the proper beacons.
      // 3) The output's datum is exactly the same accept the `prev_input` == `Some(input_ref)`.

      // Check if the datum is correct. This is done first to rule out all but the target UTxO.
      // The rest of the checks will just check if the UTxO is properly configured.
      if req_datum == output.datum {
        // Check if the output is to this swap address.
        if swap_addr == output.address {
          // Check if output assets are valid
          expect True = valid_swap_value(
            output.value,
            beacon_id,
            price_graph
          )

          output.value
        }

        // This cannot be the corresponding output so recurse.
        else {
          swap_output_value(
            swap_addr,
            beacon_id,
            price_graph,
            req_datum,
            rest
          )
        }
      }

      // This cannot be the corresponding output so recurse.
      else {
        swap_output_value(
          swap_addr,
          beacon_id,
          price_graph,
          req_datum,
          rest
        )
      }
    }
  }
}

// Compare the input and output to check that the swap is valid.
pub fn valid_swap(
  input_ref: OutputReference,
  input_val: Value,
  invalid_hereafter: Option<Int>,
  swap_addr: Address,
  beacon_id: PolicyId,
  price_graph: Pairs<AssetName, Offer>,
  offer_index: Int,
  ask_index: Int,
  expiration: Option<Int>,
  outputs: List<Output>
) -> Bool {
  
  let req_datum =
    SwapDatum(
      beacon_id,
      price_graph,
      Some(input_ref),
      expiration
    ) |> InlineDatum

  // Make sure the swap is not already expired.
  expect True = when (expiration, invalid_hereafter) is {
    (None, _) -> True
    (Some(expir), Some(hereafter)) -> 
      error_if_false(@"invalid-hereafter must be <= expiration", hereafter <= expir)
    (Some(_),None) -> error "invalid-hereafter required but not set"
  }

  // Get the Offer and Ask
  expect Some(Pair(_, Offer {
    asset_id: offer_id,
    asset_name: offer_name,
    asks
  })) = list.at(price_graph, offer_index)

  expect Some(Pair(_, Ask {
    asset_id: ask_id,
    asset_name: ask_name,
    price: price
  })) = list.at(asks, ask_index)

  // Check if input assets are valid
  expect True =
    valid_swap_value(
      input_val,
      beacon_id,
      price_graph
    )

  // Get the output to the script corresponding to the input being spent.
  let output_val =
    swap_output_value(
      swap_addr,
      beacon_id,
      price_graph,
      req_datum,
      outputs
    )

  // We've validated that assets in the input are either beacons, associated with beacons, or Ada.
  // Now we validate that assets other than Offer, Ask, and Ada have not changed
  let (offer_taken, ask_given) = pairs.foldl(
    price_graph, 
    (0, 0), 
    fn(_, Offer{asset_id, asset_name, ..}, acc) {
      let (offer, ask) = acc
      let input_quantity = assets.quantity_of(input_val, asset_id, asset_name)
      let output_quantity = assets.quantity_of(output_val, asset_id, asset_name)

      if asset_id == offer_id && asset_name == offer_name {
        // The amount of offer tokens that have been taken
        (input_quantity - output_quantity, ask)
      } else if asset_id == ask_id && asset_name == ask_name {
        // The amount of ask tokens that have been given
        (offer, output_quantity - input_quantity)
      } else if asset_id == assets.ada_policy_id {
        // Ada handled separately later because it can always be deposited
        (offer, ask)
      } else {
        /// Error: Only Offer, Ask, and Ada asset quantities can change
        expect input_quantity == output_quantity

        (offer, ask)
      }
    }
  )

  // Ada can always be deposited if not part of the pair.
  expect True = 
    if offer_id == #"" || ask_id == #"" {
      True
    } else {
      error_if_false(
       @"Ada can only be deposited",
        assets.lovelace_of(output_val) -  assets.lovelace_of(input_val) >= 0
      )
    }

  // The swap_ratio must be correct. To avoid rounding issues, the ask_given is multiplied
  // by the price_den. This is mathematically equivalent to:
  // offer_taken * price_num / price_den <= ask_given
  trace_if_false( 
    @"Fail: offer_taken * price <= ask_given",
    offer_taken * price.numerator <= ask_given * price.denominator
  ) &&

  // The ask asset cannot be taken. This would allow the swap to go in reverse.
  trace_if_false(
    @"The ask asset cannot be taken from the swap",
    ask_given >= 0 // Negative would mean it was taken.
  )
}
