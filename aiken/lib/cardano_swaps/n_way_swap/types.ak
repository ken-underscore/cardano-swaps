use cardano/transaction.{OutputReference}
use cardano/assets.{PolicyId,AssetName}
use cardano_swaps/common/types.{Rational}

pub type SwapDatum {
  SwapDatum { 
    beacon_id: PolicyId, // The beacon policy id for n-way swaps.
    price_graph: Pairs<AssetName, Offer>, // The mapping from offer asset to ask asset with the price ratio: ask/offer. Maps from beacon name of the offer asset to the Offer.
    prev_input: Option<OutputReference>,
    expiration: Option<Int>
  }
}

pub type SwapRedeemer {
  SpendWithMint
  SpendWithStake
  Swap {
    offer_index: Int,
    ask_index: Int
  }
}

pub type Offer {
  asset_id: PolicyId,
  asset_name: AssetName,
  asks: Pairs<AssetName, Ask> // Maps from the beacon name of the ask asset to the Ask.
}

pub type Ask {
  asset_id: PolicyId,
  asset_name: AssetName,
  price: Rational // The price of ratio of the ask asset to the offer asset.
}

pub type TrancheDatum {
    TrancheDatum {
        beacon_id: PolicyId, // The beacon policy id for n-way swaps.
        price_graphs: List<Pairs<AssetName, Offer>>, // A collection of mappings from Ask to Offer asset with the price ratio: Ask/Offer, each entry in the list is a different n-way swap in the tranche.
        prev_input: Option<OutputReference>,
        expiration: Option<Int>
    }
}