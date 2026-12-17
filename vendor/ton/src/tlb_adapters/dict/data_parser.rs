use std::collections::HashMap;

use super::label_type::DictLabelType;
use crate::tlb_adapters::DictValAdapter;
use crate::tlb_adapters::node_budget::WalkBudget;
use num_bigint::BigUint;
use num_traits::One;
use ton_core::bail_ton_core_data;
use ton_core::cell::CellParser;
use ton_core::errors::TonCoreError;
use ton_core::traits::tlb::TLB;
use ton_core::types::tlb_core::adapters::UnaryLen;

pub struct DictDataParser {
    key_bits_len: usize,
    cur_key_prefix: BigUint, // store leading 1 to determinate len properly
}

impl DictDataParser {
    pub fn new(key_len_bits: usize) -> DictDataParser {
        DictDataParser {
            key_bits_len: key_len_bits,
            cur_key_prefix: BigUint::one(),
        }
    }

    pub fn read<VA: DictValAdapter>(
        &mut self,
        parser: &mut CellParser,
    ) -> Result<HashMap<BigUint, VA::ValType>, TonCoreError> {
        // reset state in case of reusing
        self.cur_key_prefix = BigUint::one();

        // the cells are untrusted and may share subtrees: the walk is bounded, not the BoC
        let budget = WalkBudget::enter();
        let mut result = HashMap::new();
        self.parse_impl::<VA>(parser, &mut result, &budget)?;
        Ok(result)
    }

    fn parse_impl<VA: DictValAdapter>(
        &mut self,
        parser: &mut CellParser,
        dst: &mut HashMap<BigUint, VA::ValType>,
        budget: &WalkBudget,
    ) -> Result<(), TonCoreError> {
        budget.visit_node()?;

        // will rollback prefix to original value at the end of the function
        let origin_key_prefix_len = self.cur_key_prefix.bits();

        // a label is never longer than the key bits not consumed yet (HmLabel ~n m, n <= m):
        // every length below is checked against it before it sizes a shift or an allocation
        let key_bits_left = self.key_bits_left()?;
        let label_type = self.detect_label_type(parser)?;
        match label_type {
            DictLabelType::Same => {
                let prefix_val = parser.read_bit()?;
                let prefix_len = Self::read_label_len(parser, key_bits_left)?;
                if prefix_val {
                    self.cur_key_prefix += 1u32;
                    self.cur_key_prefix <<= prefix_len;
                    self.cur_key_prefix -= 1u32;
                } else {
                    self.cur_key_prefix <<= prefix_len;
                }
            }
            DictLabelType::Short => {
                let prefix_len = *UnaryLen::read(parser)?;
                Self::check_label_len(prefix_len, key_bits_left)?;
                if prefix_len != 0 {
                    let val = parser.read_num::<BigUint>(prefix_len)?;
                    self.cur_key_prefix <<= prefix_len;
                    self.cur_key_prefix |= val;
                }
            }
            DictLabelType::Long => {
                let prefix_len = Self::read_label_len(parser, key_bits_left)?;
                if prefix_len != 0 {
                    let val: BigUint = parser.read_num(prefix_len)?;
                    self.cur_key_prefix <<= prefix_len;
                    self.cur_key_prefix |= val;
                }
            }
        }
        // the label fits the key, so the prefix is the whole key (a leaf) or shorter (a fork)
        if self.key_bits_left()? == 0 {
            let mut key = BigUint::one() << self.key_bits_len;
            key ^= &self.cur_key_prefix;
            dst.insert(key, VA::read(parser)?);
        } else {
            let left_ref = parser.read_next_ref()?;
            self.cur_key_prefix <<= 1;
            self.parse_impl::<VA>(&mut left_ref.parser(), dst, budget)?;

            let right_ref = parser.read_next_ref()?;
            self.cur_key_prefix += BigUint::one();
            self.parse_impl::<VA>(&mut right_ref.parser(), dst, budget)?;
        }
        self.cur_key_prefix >>= self.cur_key_prefix.bits() - origin_key_prefix_len;
        Ok(())
    }

    fn detect_label_type(&self, parser: &mut CellParser) -> Result<DictLabelType, TonCoreError> {
        let label = if parser.read_bit()? {
            if parser.read_bit()? {
                DictLabelType::Same
            } else {
                DictLabelType::Long
            }
        } else {
            DictLabelType::Short
        };
        Ok(label)
    }

    /// Key bits not consumed yet on the path to the current node.
    fn key_bits_left(&self) -> Result<usize, TonCoreError> {
        // cur_key_prefix contains leading bit
        let consumed = self.cur_key_prefix.bits().saturating_sub(1);
        match (self.key_bits_len as u64).checked_sub(consumed) {
            Some(left) => Ok(left as usize),
            None => bail_ton_core_data!(
                "Dict key prefix is longer than the key: {consumed} > {}",
                self.key_bits_len
            ),
        }
    }

    /// Reads `n:(#<= m)` of a long or same label, `m` being the key bits left.
    fn read_label_len(
        parser: &mut CellParser,
        key_bits_left: usize,
    ) -> Result<usize, TonCoreError> {
        let label_len = parser.read_num::<usize>(Self::label_len_bits(key_bits_left))?;
        Self::check_label_len(label_len, key_bits_left)?;
        Ok(label_len)
    }

    /// Width of `#<= m`: as many bits as `m` itself takes, that is ceil(log2(m + 1)).
    fn label_len_bits(key_bits_left: usize) -> usize {
        (usize::BITS - key_bits_left.leading_zeros()) as usize
    }

    fn check_label_len(label_len: usize, key_bits_left: usize) -> Result<(), TonCoreError> {
        if label_len > key_bits_left {
            bail_ton_core_data!(
                "Dict label is longer than the key bits left: {label_len} > {key_bits_left}"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_tlb::{AccountState, MaybeAccount, ShardAccount, StateInit};
    use crate::tlb_adapters::DictValAdapterNum;
    use crate::tlb_adapters::node_budget::MAX_WALK_NODES;
    use std::time::{Duration, Instant};
    use ton_core::cell::TonCell;

    // WC-2b: the library dictionary of a StateInit whose `same` label is longer than the key,
    // followed by a fork: the next length was sized from a wrapped subtraction (2^61 bytes).
    const WC2B_STATE_INIT: &str = "te6ccgEBAwEAXwABAQwBApd/////////////////////////////////////////////////+AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAgIAEd//////////8A==";
    // WC-2: a well-formed library dictionary of 27 cells, 24 forks deep, both references of
    // every fork being the same cell: 2^24 keys.
    const WC2_STATE_INIT: &str = "te6ccgEBGwEAtgABAQwBAgFIAgICAUgDAwIBSAQEAgFIBQUCAUgGBgIBSAcHAgFICAgCAUgJCQIBSAoKAgFICwsCAUgMDAIBSA0NAgFIDg4CAUgPDwIBSBAQAgFIERECAUgSEgIBSBMTAgFIFBQCAUgVFQIBSBYWAgFIFxcCAUgYGAIBSBkZAWl//////////////////////////////////4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEBoAAA==";
    // far above what the refused inputs take, far below what they took before
    const FAIL_FAST: Duration = Duration::from_secs(5);

    type U8Val = DictValAdapterNum<u8, 8>;

    fn read_u8_dict(
        key_bits_len: usize,
        root: &TonCell,
    ) -> Result<HashMap<BigUint, u8>, TonCoreError> {
        DictDataParser::new(key_bits_len).read::<U8Val>(&mut root.parser())
    }

    fn cell(bits: &str, refs: &[&TonCell]) -> anyhow::Result<TonCell> {
        let mut builder = TonCell::builder();
        for bit in bits.chars().filter(|bit| !bit.is_whitespace()) {
            builder.write_bit(bit == '1')?;
        }
        for cell_ref in refs {
            builder.write_ref((*cell_ref).clone())?;
        }
        Ok(builder.build()?)
    }

    /// A dictionary of `depth`-bit keys made of `depth + 1` cells: every fork has an empty
    /// label and points twice at the next cell, the single leaf holds 0xAB.
    fn shared_tree(depth: usize) -> anyhow::Result<TonCell> {
        let mut node = cell("00 10101011", &[])?;
        for _ in 0..depth {
            node = cell("00", &[&node, &node])?;
        }
        Ok(node)
    }

    fn assert_refused<T>(result: Result<T, TonCoreError>, expected: &str) {
        match result {
            Ok(_) => panic!("must be refused: {expected}"),
            Err(err) => assert!(
                err.to_string().contains(expected),
                "unexpected error: {err}"
            ),
        }
    }

    #[test]
    fn test_dict_wc2b_label_longer_than_key_is_refused() {
        let started = Instant::now();
        let result = StateInit::from_boc_base64(WC2B_STATE_INIT);
        assert_refused(
            result,
            "Dict label is longer than the key bits left: 300 > 256",
        );
        assert!(started.elapsed() < FAIL_FAST);
    }

    #[test]
    fn test_dict_wc2_shared_cells_walk_is_bounded() {
        let started = Instant::now();
        let result = StateInit::from_boc_base64(WC2_STATE_INIT);
        assert_refused(result, "Too many nodes on the paths of a dict");
        assert!(started.elapsed() < FAIL_FAST);
    }

    #[test]
    fn test_dict_label_len_is_bound_for_every_label_type() -> anyhow::Result<()> {
        // hml_same$11 v:Bit n:(#<= 8): n = 9
        assert_refused(read_u8_dict(8, &cell("11 0 1001", &[])?), "9 > 8");
        // hml_long$10 n:(#<= 8) s:(n * Bit): n = 15, the bits are there
        let long = cell("10 1111 111111111111111 00000000", &[])?;
        assert_refused(read_u8_dict(8, &long), "15 > 8");
        // hml_short$0 len:(Unary ~n) s:(n * Bit): n = 9
        let short = cell("0 1111111110 000000000 00000000", &[])?;
        assert_refused(read_u8_dict(8, &short), "9 > 8");

        // below a fork one key bit is gone: the label is checked against what is left
        let leaf = cell("11 0 1001 00000000", &[])?;
        assert_refused(read_u8_dict(9, &cell("00", &[&leaf, &leaf])?), "9 > 8");
        let leaf = cell("0 111111110 00000000 00000000", &[])?;
        assert_refused(read_u8_dict(8, &cell("00", &[&leaf, &leaf])?), "8 > 7");
        let leaf = cell("11 0 111 00000000", &[])?;
        assert_eq!(read_u8_dict(8, &cell("00", &[&leaf, &leaf])?)?.len(), 2);

        // the whole key in one label of each type is a leaf
        let expected = HashMap::from([(BigUint::from(0xFFu32), 0x5Au8)]);
        for bits in [
            "11 1 1000 01011010",
            "10 1000 11111111 01011010",
            "0 111111110 11111111 01011010",
        ] {
            assert_eq!(read_u8_dict(8, &cell(bits, &[])?)?, expected, "{bits}");
        }
        // a label that ends before the key does needs a fork
        assert!(read_u8_dict(8, &cell("11 1 0111 01011010", &[])?).is_err());
        Ok(())
    }

    #[test]
    fn test_dict_label_len_width_matches_the_builder() {
        // data_builder.rs: (key_bits_len_left as f32 + 1.0).log2().ceil()
        for key_bits_left in 0..=4096usize {
            let expected = (key_bits_left as f32 + 1.0).log2().ceil() as usize;
            assert_eq!(
                DictDataParser::label_len_bits(key_bits_left),
                expected,
                "{key_bits_left}"
            );
        }
    }

    #[test]
    fn test_dict_walk_budget() -> anyhow::Result<()> {
        // a complete 15-bit dictionary is 2^16 - 1 nodes: the largest one inside the budget
        assert_eq!(MAX_WALK_NODES, 1 << 16);
        let dict = read_u8_dict(15, &shared_tree(15)?)?;
        assert_eq!(dict.len(), 1 << 15);
        assert!(dict.values().all(|value| *value == 0xAB));

        for depth in [16, 24, 64, 256] {
            let started = Instant::now();
            assert_refused(read_u8_dict(depth, &shared_tree(depth)?), "Too many nodes");
            assert!(started.elapsed() < FAIL_FAST, "depth {depth}");
        }

        // nothing is left over for the next dictionary on this thread
        assert_eq!(read_u8_dict(15, &shared_tree(15)?)?.len(), 1 << 15);
        Ok(())
    }

    #[test]
    fn test_dict_state_init_without_library() -> anyhow::Result<()> {
        // state_init for UQCJ7Quj9gM_SE3uwOk3gEJC2JFQcgg0s7CSpLr7B_2yiHPG (see state_init.rs)
        let boc_hex = "b5ee9c720102160100030400020134020100510000082f29a9a31738dd3a33f904d35e2f4f6f9af2d2f9c563c05faa6bb0b12648d5632083ea3f89400114ff00f4a413f4bcf2c80b03020120090404f8f28308d71820d31fd31fd31f02f823bbf264ed44d0d31fd31fd3fff404d15143baf2a15151baf2a205f901541064f910f2a3f80024a4c8cb1f5240cb1f5230cbff5210f400c9ed54f80f01d30721c0009f6c519320d74a96d307d402fb00e830e021c001e30021c002e30001c0039130e30d03a4c8cb1f12cb1fcbff08070605000af400c9ed54006c810108d718fa00d33f305224810108f459f2a782106473747270748018c8cb05cb025005cf165003fa0213cb6acb1f12cb3fc973fb000070810108d718fa00d33fc8542047810108f451f2a782106e6f746570748018c8cb05cb025006cf165004fa0214cb6a12cb1fcb3fc973fb0002006ed207fa00d4d422f90005c8ca0715cbffc9d077748018c8cb05cb0222cf165005fa0214cb6b12ccccc973fb00c84014810108f451f2a702020148130a0201200c0b0059bd242b6f6a2684080a06b90fa0218470d4080847a4937d29910ce6903e9ff9837812801b7810148987159f31840201200e0d0011b8c97ed44d0d70b1f8020158120f02012011100019af1df6a26840106b90eb858fc00019adce76a26840206b90eb85ffc0003db29dfb513420405035c87d010c00b23281f2fff274006040423d029be84c6002e6d001d0d3032171b0925f04e022d749c120925f04e002d31f218210706c7567bd22821064737472bdb0925f05e003fa403020fa4401c8ca07cbffc9d0ed44d0810140d721f404305c810108f40a6fa131b3925f07e005d33fc8258210706c7567ba923830e30d03821064737472ba925f06e30d1514008a5004810108f45930ed44d0810140d720c801cf16f400c9ed540172b08e23821064737472831eb17080185005cb055003cf1623fa0213cb6acb1fcb3fc98040fb00925f03e2007801fa00f40430f8276f2230500aa121bef2e0508210706c7567831eb17080185004cb0526cf1658fa0219f400cb6917cb1f5260cb3f20c98040fb0006";
        let source = TonCell::from_boc_hex(boc_hex)?;
        let state_init = StateInit::from_boc_hex(boc_hex)?;
        assert!(state_init.code.is_some() && state_init.data.is_some());
        assert!(state_init.library.is_empty());
        assert_eq!(state_init.to_cell()?, source);
        Ok(())
    }

    #[test]
    fn test_dict_state_init_with_library() -> anyhow::Result<()> {
        // the masterchain account of test_block_tlb_shard_account_tick_tock (shard_account.rs)
        let account_boc_hex = "b5ee9c7201020d0100017500015099602ce40fd84286bddb06f8bcc9fceb7e3027f9826c8985017f16cba12363cc000016e2cc89c18101036fcff34517c7bdf5187c55af4f8b61fdc321588c7ab768dee24b006df29106458d7cf21881f4800000000000005b8b322706090311d3e017f009080202016206030142bf412429205ea66d6f2004edfa570f6f56b3e85e59baa1befbc73b7da5d55bdc61040104123405000456780142bf5a2eef5056775f5b9572ff3ad63dd2a71d1fb281ca177a5e1c74730eccb2e51307000fabacabadabacaba8004811fd096c00000000000000000000000000000000000000000000000000000000000000000114ff00f4a413f4a0f2c80b0a0201200c0b00dfa5ffff76a268698fe9ffe8e42c5267858f90e785ffe4f6aa6467c444ffb365ffc10802faf0807d014035e7a064b87d804077e7857fc10803dfd2407d014035e7a064b86467cd8903a32b9ba4410803ade68afd014035e7a045ea432b6363796103bb7b9363210c678b64b87d807d80400002d2";
        let shard_account = ShardAccount::from_boc_hex(account_boc_hex)?;
        let MaybeAccount::Account(account) = &*shard_account.account else {
            panic!("the account must exist");
        };
        let AccountState::Active(active) = &account.storage.state else {
            panic!("the account must be active");
        };
        let state_init = &active.state_init;
        assert_eq!(state_init.library.len(), 2);

        // the same StateInit on its own, as a message carries it
        let state_init_boc = state_init.to_boc()?;
        let parsed = StateInit::from_boc(state_init_boc.clone())?;
        assert_eq!(&parsed, state_init);
        assert_eq!(parsed.to_boc()?, state_init_boc);

        Ok(())
    }
}
