//! Toncenter Emulate API request construction and response parsing.

use std::collections::HashMap;
use std::str::FromStr;

use num_bigint::BigUint;
use serde::Deserialize;
use ton::ton_core::types::TonAddress;

use crate::domain::bounded_diagnostic;
use crate::transport::build_toncenter_url;
use crate::types::Boc;
use crate::{
    Base64Hash, DomainError, ErrorCategory, ErrorCode, HttpHeader, HttpMethod, HttpRequest,
    HttpRequestId, NonEmptyString, RetryAdvice, SendEmulation, SendEmulationAction,
    SendEmulationTransaction, TonAddressString, UnsignedDecimalString, WalletClientConfig,
    WalletClientError,
};

#[derive(Debug)]
pub(super) struct EvaluatedEmulation {
    pub(super) summary: SendEmulation,
    pub(super) wallet_succeeded: bool,
    pub(super) compute_exit_code: Option<i32>,
    pub(super) action_result_code: Option<i32>,
    /// The root wallet transaction's message delivery, when its counters are usable.
    pub(super) delivery: Option<RootDelivery>,
    /// The length of the root wallet transaction's `out_msgs` list, when it is
    /// a list: one entry for each outgoing message the wallet created.
    pub(super) out_messages: Option<usize>,
    /// The root wallet transaction's fee components, when all of them are usable.
    pub(super) composition: Option<RootComposition>,
    /// The root wallet transaction's forwarding fees, when both are usable.
    pub(super) forwarding: Option<RootForwarding>,
}

impl EvaluatedEmulation {
    /// How the root wallet transaction delivered `messages` outgoing messages.
    ///
    /// The action counters decide when they are usable; only otherwise does
    /// the length of the root's `out_msgs` list. `None` means that neither
    /// records the delivery, never that nothing was created.
    pub(super) fn message_creation(&self, messages: usize) -> Option<MessageCreation> {
        let creation = if let Some(delivery) = self.delivery {
            if delivery.created_all(messages) {
                MessageCreation::Every
            } else if delivery.skipped_all(messages) {
                MessageCreation::Nothing
            } else {
                MessageCreation::Partial
            }
        } else {
            match self.out_messages? {
                created if created == messages => MessageCreation::Every,
                0 => MessageCreation::Nothing,
                _ => MessageCreation::Partial,
            }
        };
        Some(creation)
    }
}

/// How the root wallet transaction delivered the requested outgoing messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MessageCreation {
    /// It created every message and skipped none.
    Every,
    /// It created none of them.
    Nothing,
    /// Any other delivery, such as only some of the messages.
    Partial,
}

/// How the root wallet transaction's action phase handled its actions.
///
/// Read leniently from the answer: unusable counters leave this absent and
/// never change how the rest of the answer parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RootDelivery {
    /// `tot_actions`: every action in the wallet's action list.
    pub(super) total_actions: u16,
    /// `skipped_actions`: actions skipped under send mode +2.
    pub(super) skipped_actions: u16,
    /// `msgs_created`: outgoing messages the action phase created.
    pub(super) messages_created: u16,
}

impl RootDelivery {
    /// Whether the wallet created each of `messages` outgoing messages and skipped none.
    pub(super) fn created_all(self, messages: usize) -> bool {
        usize::from(self.total_actions) == messages
            && usize::from(self.messages_created) == messages
            && self.skipped_actions == 0
    }

    /// Whether the wallet skipped each of `messages` outgoing messages and created none.
    pub(super) fn skipped_all(self, messages: usize) -> bool {
        usize::from(self.total_actions) == messages
            && usize::from(self.skipped_actions) == messages
            && self.messages_created == 0
    }
}

/// Root wallet transaction fee components that only a shortfall quote reads.
///
/// Read leniently from the answer, separately from [`RootDelivery`], so a
/// created operation keeps its fee even when one of these is unusable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RootComposition {
    /// `total_action_fees`; the protocol omits it when it is zero.
    pub(super) total_action_fees: BigUint,
    /// The compute phase's `gas_used`.
    pub(super) gas_used: BigUint,
    /// `storage_fees_collected`; zero only when the storage phase is absent.
    pub(super) storage_fees: BigUint,
}

/// Root wallet transaction forwarding fees, from which a preview prices the
/// wallet's spend on the messages that this transaction created.
///
/// Read leniently from the answer, separately from [`RootComposition`]: a
/// created operation needs neither its gas nor its storage fee. Whether the
/// values can price a message is decided where they are used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RootForwarding {
    /// `total_action_fees`: the forwarding fees' part that the action phase
    /// keeps; the protocol omits it when it is zero.
    pub(super) total_action_fees: BigUint,
    /// `total_fwd_fees`: the whole forwarding fees of the created messages,
    /// which includes the action fees; the protocol omits it when it is zero.
    pub(super) total_fwd_fees: BigUint,
}

/// Builds the Emulate API request; `mc_block_seqno` pins the emulated state
/// to that masterchain block, and `None` asks for the current state.
pub(super) fn build_emulation_request(
    config: &WalletClientConfig,
    id: HttpRequestId,
    signed_boc: &Boc,
    mc_block_seqno: Option<u32>,
) -> Result<HttpRequest, WalletClientError> {
    let body = serde_json::to_vec(&serde_json::json!({
        "boc": signed_boc,
        "ignore_chksig": true,
        "include_code_data": false,
        "include_address_book": false,
        "include_metadata": false,
        "with_actions": true,
        "mc_block_seqno": mc_block_seqno,
    }))
    .map_err(|_| WalletClientError::StateUnavailable)?;

    Ok(HttpRequest {
        id,
        method: HttpMethod::Post,
        url: build_toncenter_url(config, &["api", "emulate", "v1", "emulateTrace"], &[])?,
        headers: vec![
            HttpHeader {
                name: "Accept".to_owned(),
                value: "application/json".to_owned(),
            },
            HttpHeader {
                name: "Content-Type".to_owned(),
                value: "application/json".to_owned(),
            },
        ],
        body,
        timeout_ms: config.providers.request_timeout_ms,
    })
}

pub(super) fn parse_emulation(
    body: &[u8],
    expected_source: &TonAddressString,
) -> Result<EvaluatedEmulation, DomainError> {
    let response: EmulateTraceResponse =
        serde_json::from_slice(body).map_err(|error| invalid_response(error.to_string()))?;

    let wallet = response
        .transactions
        .get(&response.trace.tx_hash)
        .ok_or_else(|| invalid_response("emulation trace root transaction is missing"))?;

    let wallet_address = TonAddress::from_str(&wallet.account)
        .map_err(|error| invalid_response(format!("invalid emulated wallet address: {error}")))?;

    if &wallet_address != expected_source.as_address() {
        return Err(invalid_response(
            "emulation trace root belongs to another account",
        ));
    }

    let wallet_fees = parse_nanograms(&wallet.total_fees, "wallet transaction fees")?;
    let trace_fees =
        response
            .transactions
            .values()
            .try_fold(BigUint::default(), |total, transaction| {
                parse_nanograms(&transaction.total_fees, "trace transaction fees").map(|fees| {
                    #[allow(
                        clippy::arithmetic_side_effects,
                        reason = "BigUint addition cannot overflow"
                    )]
                    let total = total + fees;
                    total
                })
            })?;

    #[allow(
        clippy::as_conversions,
        reason = "usize fits into u64 on every supported Rust target"
    )]
    let transaction_count = response.transactions.len() as u64;

    let actions = response
        .actions
        .into_iter()
        .map(parse_action)
        .collect::<Result<Vec<_>, _>>()?;

    let mut transactions = response
        .transactions
        .iter()
        .map(|(hash, transaction)| {
            let account =
                TonAddressString::try_from(transaction.account.clone()).map_err(|error| {
                    invalid_response(format!("invalid emulated transaction account: {error}"))
                })?;
            let is_root = hash == &response.trace.tx_hash;
            Ok(SendEmulationTransaction {
                account,
                succeeded: transaction_succeeded(transaction, is_root),
                is_root,
            })
        })
        .collect::<Result<Vec<_>, DomainError>>()?;
    transactions.sort_by(|left, right| {
        right
            .is_root
            .cmp(&left.is_root)
            .then_with(|| left.account.as_str().cmp(right.account.as_str()))
    });

    let wallet_succeeded = transaction_succeeded(wallet, true);

    let trace_succeeded = response
        .transactions
        .values()
        .all(|transaction| transaction_succeeded(transaction, false))
        && actions.iter().all(|action| action.succeeded);

    Ok(EvaluatedEmulation {
        summary: SendEmulation {
            mc_block_seqno: response.mc_block_seqno,
            wallet_fees_nanograms: wallet_fees.into(),
            trace_fees_nanograms: trace_fees.into(),
            transaction_count,
            actions,
            transactions,
            trace_succeeded,
            is_incomplete: response.is_incomplete,
        },
        wallet_succeeded,
        compute_exit_code: wallet
            .description
            .compute_ph
            .as_ref()
            .and_then(|phase| phase.exit_code),
        action_result_code: wallet
            .description
            .action
            .as_ref()
            .and_then(|phase| phase.result_code),
        delivery: root_delivery(&wallet.description),
        out_messages: wallet.out_msgs.as_array().map(Vec::len),
        composition: root_composition(&wallet.description),
        forwarding: root_forwarding(&wallet.description),
    })
}

fn root_delivery(description: &EmulatedTransactionDescription) -> Option<RootDelivery> {
    let action = description.action.as_ref()?;
    let count = |value: &serde_json::Value| u16::try_from(&lenient_unsigned(value)?).ok();
    Some(RootDelivery {
        total_actions: count(&action.tot_actions)?,
        skipped_actions: count(&action.skipped_actions)?,
        messages_created: count(&action.msgs_created)?,
    })
}

fn root_composition(description: &EmulatedTransactionDescription) -> Option<RootComposition> {
    let action = description.action.as_ref()?;
    let compute = description.compute_ph.as_ref()?;
    Some(RootComposition {
        total_action_fees: maybe_nanograms(&action.total_action_fees)?,
        gas_used: lenient_unsigned(&compute.gas_used)?,
        storage_fees: match &description.storage_ph {
            // `storage_ph:(Maybe TrStoragePhase)` absent: nothing was collected.
            serde_json::Value::Null => BigUint::default(),
            serde_json::Value::Object(phase) => {
                lenient_unsigned(phase.get("storage_fees_collected")?)?
            }
            serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::String(_)
            | serde_json::Value::Array(_) => return None,
        },
    })
}

fn root_forwarding(description: &EmulatedTransactionDescription) -> Option<RootForwarding> {
    let action = description.action.as_ref()?;
    Some(RootForwarding {
        total_action_fees: maybe_nanograms(&action.total_action_fees)?,
        total_fwd_fees: maybe_nanograms(&action.total_fwd_fees)?,
    })
}

/// Reads a `(Maybe Grams)` fee that the protocol stores only when nonzero:
/// an absent or `null` value is zero, any other value reads as
/// [`lenient_unsigned`] does.
fn maybe_nanograms(value: &serde_json::Value) -> Option<BigUint> {
    if value.is_null() {
        Some(BigUint::default())
    } else {
        lenient_unsigned(value)
    }
}

/// Reads a nonnegative integer that Toncenter encodes as a JSON number or as
/// a canonical decimal string; any other value is unusable.
fn lenient_unsigned(value: &serde_json::Value) -> Option<BigUint> {
    match value {
        serde_json::Value::Number(number) => number.as_u64().map(BigUint::from),
        serde_json::Value::String(text) => UnsignedDecimalString::try_from(text.as_str())
            .ok()
            .map(UnsignedDecimalString::into_biguint),
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Array(_)
        | serde_json::Value::Object(_) => None,
    }
}

pub(super) fn is_message_not_accepted(error: &DomainError) -> bool {
    let diagnostic = error.developer_message.to_ascii_lowercase();
    diagnostic.contains("external message") && diagnostic.contains("not accepted")
}

fn parse_action(action: RawEmulationAction) -> Result<SendEmulationAction, DomainError> {
    let accounts = action
        .accounts
        .into_iter()
        .map(|account| {
            TonAddressString::try_from(account).map_err(|error| {
                invalid_response(format!("invalid emulation action account: {error}"))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let transaction_hashes = action
        .transactions
        .into_iter()
        .map(|hash| {
            Base64Hash::try_from(hash).map_err(|error| {
                invalid_response(format!(
                    "invalid emulation action transaction hash: {error}"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let details_json = serde_json::to_string(&action.details)
        .map_err(|error| invalid_response(format!("invalid emulation action details: {error}")))?;

    Ok(SendEmulationAction {
        action_id: Base64Hash::try_from(action.action_id)
            .map_err(|error| invalid_response(format!("invalid emulation action id: {error}")))?,
        kind: NonEmptyString::try_from(action.kind)
            .map_err(|_| invalid_response("emulation action type is empty"))?,
        succeeded: action.success,
        accounts,
        transaction_hashes,
        details_json,
    })
}

fn transaction_succeeded(transaction: &EmulatedTransaction, require_phases: bool) -> bool {
    if transaction.description.aborted != Some(false) {
        return false;
    }

    let compute = transaction.description.compute_ph.as_ref();
    let action = transaction.description.action.as_ref();
    let compute_succeeded =
        compute.map(|phase| phase.success == Some(true) && matches!(phase.exit_code, Some(0 | 1)));
    let action_succeeded =
        action.map(|phase| phase.success == Some(true) && phase.result_code == Some(0));

    if require_phases {
        compute_succeeded == Some(true) && action_succeeded == Some(true)
    } else {
        compute_succeeded != Some(false) && action_succeeded != Some(false)
    }
}

fn parse_nanograms(value: &str, field: &str) -> Result<BigUint, DomainError> {
    BigUint::from_str(value).map_err(|error| invalid_response(format!("invalid {field}: {error}")))
}

fn invalid_response(message: impl Into<String>) -> DomainError {
    DomainError {
        code: ErrorCode::InvalidProviderResponse,
        category: ErrorCategory::ProviderProtocol,
        retry: RetryAdvice::None,
        developer_message: bounded_diagnostic(message.into()),
        provider_status: None,
        retry_after_ms: None,
        host_kind: None,
    }
}

#[derive(Deserialize)]
struct EmulateTraceResponse {
    mc_block_seqno: u32,
    trace: EmulatedTraceNode,
    transactions: HashMap<String, EmulatedTransaction>,
    #[serde(default)]
    actions: Vec<RawEmulationAction>,
    #[serde(default)]
    is_incomplete: bool,
}

#[derive(Deserialize)]
struct RawEmulationAction {
    action_id: String,
    #[serde(rename = "type")]
    kind: String,
    success: bool,
    #[serde(default)]
    accounts: Vec<String>,
    #[serde(default)]
    transactions: Vec<String>,
    #[serde(default)]
    details: serde_json::Value,
}

#[derive(Deserialize)]
struct EmulatedTraceNode {
    tx_hash: String,
}

#[derive(Deserialize)]
struct EmulatedTransaction {
    account: String,
    total_fees: String,
    description: EmulatedTransactionDescription,
    /// Read only for its length, leniently like the fields below.
    #[serde(default)]
    out_msgs: serde_json::Value,
}

// The raw `serde_json::Value` fields are read leniently by `root_delivery`,
// `root_composition`, `root_forwarding` and `parse_emulation`: any JSON value
// deserializes, so they never change whether or how the rest of an answer
// parses.
#[derive(Deserialize)]
struct EmulatedTransactionDescription {
    aborted: Option<bool>,
    compute_ph: Option<EmulatedComputePhase>,
    action: Option<EmulatedActionPhase>,
    #[serde(default)]
    storage_ph: serde_json::Value,
}

#[derive(Deserialize)]
struct EmulatedComputePhase {
    success: Option<bool>,
    exit_code: Option<i32>,
    #[serde(default)]
    gas_used: serde_json::Value,
}

#[derive(Deserialize)]
struct EmulatedActionPhase {
    success: Option<bool>,
    result_code: Option<i32>,
    #[serde(default)]
    tot_actions: serde_json::Value,
    #[serde(default)]
    skipped_actions: serde_json::Value,
    #[serde(default)]
    msgs_created: serde_json::Value,
    #[serde(default)]
    total_action_fees: serde_json::Value,
    #[serde(default)]
    total_fwd_fees: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;

    use super::*;
    use crate::types::Boc;
    use crate::{Network, ProviderConfig};
    use ton::ton_core::cell::TonCell;

    const ADDRESS: &str = "0:1111111111111111111111111111111111111111111111111111111111111111";

    #[test]
    fn builds_the_emulate_trace_request_from_the_provider_base() {
        let config = config("https://provider.example/custom/");
        let boc = Boc::try_from(TonCell::EMPTY_BOC.to_vec()).expect("valid BOC fixture");
        let request = build_emulation_request(&config, HttpRequestId { value: 9 }, &boc, None)
            .expect("emulation request must build");
        let body: serde_json::Value =
            serde_json::from_slice(&request.body).expect("request body must be JSON");

        assert_eq!(request.method, HttpMethod::Post);
        assert_eq!(
            request.url,
            "https://provider.example/custom/api/emulate/v1/emulateTrace"
        );
        assert_eq!(body["boc"], boc.to_base64());
        assert_eq!(body["ignore_chksig"], true);
        assert_eq!(body["with_actions"], true);
    }

    /// An unpinned request keeps the previous body byte for byte; a pinned
    /// one differs only by the block number.
    #[test]
    fn pins_the_emulated_state_only_when_a_block_is_given() {
        let config = config("https://provider.example/");
        let boc = Boc::try_from(TonCell::EMPTY_BOC.to_vec()).expect("valid BOC fixture");
        let previous = serde_json::to_vec(&serde_json::json!({
            "boc": boc,
            "ignore_chksig": true,
            "include_code_data": false,
            "include_address_book": false,
            "include_metadata": false,
            "with_actions": true,
            "mc_block_seqno": null,
        }))
        .expect("previous body serializes");

        let unpinned = build_emulation_request(&config, HttpRequestId { value: 1 }, &boc, None)
            .expect("unpinned request builds");
        assert_eq!(unpinned.body, previous);

        let pinned =
            build_emulation_request(&config, HttpRequestId { value: 1 }, &boc, Some(104_746_942))
                .expect("pinned request builds");
        let mut expected: serde_json::Value =
            serde_json::from_slice(&previous).expect("previous body parses");
        expected["mc_block_seqno"] = serde_json::json!(104_746_942_u32);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&pinned.body).expect("pinned body parses"),
            expected
        );
    }

    /// Reads the counters and fee components of a captured skipped answer,
    /// and zero for a `total_action_fees` or storage phase the protocol omits.
    #[test]
    fn reads_the_root_delivery_and_fee_components() {
        let source = TonAddressString::try_from(ADDRESS).expect("test address must parse");
        let mut root = transaction(ADDRESS, "396627", false, true, true, 0, 0);
        root["description"]["storage_ph"] = serde_json::json!({
            "storage_fees_collected": "26",
            "status_change": "unchanged"
        });
        root["description"]["compute_ph"]["gas_used"] = serde_json::json!("3560");
        let action = &mut root["description"]["action"];
        action["tot_actions"] = serde_json::json!(1);
        action["skipped_actions"] = serde_json::json!(1);
        action["msgs_created"] = serde_json::json!(0);
        action["total_action_fees"] = serde_json::json!("1666");

        let parsed = parse(&root, &source).expect("answer parses");
        assert_eq!(
            parsed.delivery,
            Some(RootDelivery {
                total_actions: 1,
                skipped_actions: 1,
                messages_created: 0,
            })
        );
        let delivery = parsed.delivery.expect("delivery is present");
        assert!(delivery.skipped_all(1));
        assert!(!delivery.created_all(1));
        assert!(!delivery.skipped_all(2));
        assert_eq!(
            parsed.composition,
            Some(RootComposition {
                total_action_fees: BigUint::from(1666_u32),
                gas_used: BigUint::from(3560_u32),
                storage_fees: BigUint::from(26_u32),
            })
        );

        let mut omitted = root.clone();
        let description = omitted["description"]
            .as_object_mut()
            .expect("description object");
        let _ = description.remove("storage_ph");
        let _ = description["action"]
            .as_object_mut()
            .expect("action object")
            .remove("total_action_fees");
        let parsed = parse(&omitted, &source).expect("answer parses");
        assert_eq!(
            parsed.composition,
            Some(RootComposition {
                total_action_fees: BigUint::default(),
                gas_used: BigUint::from(3560_u32),
                storage_fees: BigUint::default(),
            })
        );
    }

    /// Reads the forwarding fees of captured created and skipped answers as
    /// numbers or decimal strings, an omitted fee as zero, and leaves the
    /// record absent for a malformed fee or a missing action phase; created
    /// answers keep it without gas or storage fees, which only the
    /// composition needs. The delivery and composition never depend on it.
    #[test]
    fn reads_the_root_forwarding_fees_leniently() {
        let source = TonAddressString::try_from(ADDRESS).expect("test address must parse");
        let forwarding = |action: u32, total: u32| {
            Some(RootForwarding {
                total_action_fees: BigUint::from(action),
                total_fwd_fees: BigUint::from(total),
            })
        };
        // The captured mode-3 1e8 answer at block 104746942.
        let mut created = transaction(ADDRESS, "419405", false, true, true, 0, 0);
        created["description"]["storage_ph"] = serde_json::json!({
            "storage_fees_collected": "26",
            "status_change": "unchanged"
        });
        created["description"]["compute_ph"]["gas_used"] = serde_json::json!("3560");
        let action = &mut created["description"]["action"];
        action["tot_actions"] = serde_json::json!(1);
        action["skipped_actions"] = serde_json::json!(0);
        action["msgs_created"] = serde_json::json!(1);
        action["total_action_fees"] = serde_json::json!("24444");
        action["total_fwd_fees"] = serde_json::json!("73334");
        let parsed = parse(&created, &source).expect("answer parses");
        assert_eq!(parsed.forwarding, forwarding(24_444, 73_334));
        assert!(parsed.composition.is_some());
        let delivery = parsed.delivery;
        assert!(delivery.is_some_and(|delivery| delivery.created_all(1)));

        let mut numbers = created.clone();
        numbers["description"]["action"]["total_action_fees"] = serde_json::json!(24_444);
        numbers["description"]["action"]["total_fwd_fees"] = serde_json::json!(73_334);
        assert_eq!(
            parse(&numbers, &source).expect("answer parses").forwarding,
            forwarding(24_444, 73_334)
        );

        // A skipped answer reports its fine and a `null` forwarding total.
        let mut skipped = created.clone();
        skipped["description"]["action"]["skipped_actions"] = serde_json::json!(1);
        skipped["description"]["action"]["msgs_created"] = serde_json::json!(0);
        skipped["description"]["action"]["total_action_fees"] = serde_json::json!("1666");
        skipped["description"]["action"]["total_fwd_fees"] = serde_json::Value::Null;
        assert_eq!(
            parse(&skipped, &source).expect("answer parses").forwarding,
            forwarding(1_666, 0)
        );
        let mut omitted = skipped.clone();
        let _ = omitted["description"]["action"]
            .as_object_mut()
            .expect("action object")
            .remove("total_fwd_fees");
        assert_eq!(
            parse(&omitted, &source).expect("answer parses").forwarding,
            forwarding(1_666, 0)
        );

        for value in [
            serde_json::json!(-73_334),
            serde_json::json!(73_334.5),
            serde_json::json!("073334"),
            serde_json::json!("+73334"),
            serde_json::json!("0x11e76"),
            serde_json::json!([73_334]),
            serde_json::json!({ "value": 73_334 }),
            serde_json::json!(true),
        ] {
            for field in ["total_action_fees", "total_fwd_fees"] {
                let mut root = created.clone();
                root["description"]["action"][field] = value.clone();
                let parsed = parse(&root, &source).expect("answer still parses");
                assert_eq!(parsed.forwarding, None, "{field} {value}");
                assert_eq!(parsed.delivery, delivery, "{field} {value}");
                if field == "total_fwd_fees" {
                    assert!(parsed.composition.is_some(), "{value}");
                }
            }
        }

        // Gas and storage fees are not part of the forwarding record.
        let mut bare = created.clone();
        let description = bare["description"]
            .as_object_mut()
            .expect("description object");
        let _ = description.remove("storage_ph");
        let _ = description["compute_ph"]
            .as_object_mut()
            .expect("compute object")
            .remove("gas_used");
        let parsed = parse(&bare, &source).expect("answer parses");
        assert_eq!(parsed.composition, None);
        assert_eq!(parsed.forwarding, forwarding(24_444, 73_334));

        let mut no_action = created;
        no_action["description"]["action"] = serde_json::Value::Null;
        assert_eq!(
            parse(&no_action, &source)
                .expect("answer parses")
                .forwarding,
            None
        );
    }

    /// Unusable new fields leave the rest of the answer, and so every default
    /// preview, exactly as without them; they only make the reading absent.
    #[test]
    fn unusable_delivery_fields_never_change_the_default_parse() {
        let source = TonAddressString::try_from(ADDRESS).expect("test address must parse");
        let plain = transaction(ADDRESS, "11", false, true, true, 0, 0);
        let baseline = parse(&plain, &source).expect("plain answer parses");
        assert_eq!(baseline.delivery, None);
        assert_eq!(baseline.out_messages, None);
        assert_eq!(baseline.composition, None);
        // Both omitted `(Maybe Grams)` fees read as zero; admission decides.
        assert_eq!(
            baseline.forwarding,
            Some(RootForwarding {
                total_action_fees: BigUint::default(),
                total_fwd_fees: BigUint::default(),
            })
        );

        let unusable = [
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("01"),
            serde_json::json!("+1"),
            serde_json::json!("x"),
            serde_json::json!(65_536),
            serde_json::json!([1]),
            serde_json::json!({ "value": 1 }),
            serde_json::json!(true),
        ];
        for value in unusable {
            let mut root = plain.clone();
            root["out_msgs"] = value.clone();
            root["description"]["storage_ph"] = value.clone();
            root["description"]["compute_ph"]["gas_used"] = value.clone();
            for field in [
                "tot_actions",
                "skipped_actions",
                "msgs_created",
                "total_action_fees",
                "total_fwd_fees",
            ] {
                root["description"]["action"][field] = value.clone();
            }
            let parsed = parse(&root, &source).expect("answer still parses");
            assert_eq!(parsed.summary, baseline.summary, "{value}");
            assert_eq!(parsed.wallet_succeeded, baseline.wallet_succeeded);
            assert_eq!(parsed.delivery, None, "{value}");
            let list_length = value.as_array().map(Vec::len);
            assert_eq!(parsed.out_messages, list_length, "{value}");
            assert_eq!(parsed.composition, None, "{value}");
            // Only the uint16-overflowing count is a valid fee.
            let forwarding = (value == serde_json::json!(65_536)).then(|| RootForwarding {
                total_action_fees: BigUint::from(65_536_u32),
                total_fwd_fees: BigUint::from(65_536_u32),
            });
            assert_eq!(parsed.forwarding, forwarding, "{value}");
        }

        // A present storage phase without its collected fee is unknown, not zero.
        let mut root = plain;
        root["description"]["storage_ph"] = serde_json::json!({ "status_change": "unchanged" });
        root["description"]["compute_ph"]["gas_used"] = serde_json::json!("3560");
        root["description"]["action"]["total_action_fees"] = serde_json::json!("1666");
        assert_eq!(
            parse(&root, &source).expect("answer parses").composition,
            None
        );
    }

    /// A counter beyond the TL-B `uint16` range, as a number or as a decimal
    /// string, leaves the delivery unknown; the unbounded fee components keep
    /// their reading, and the largest `uint16` is still a count.
    #[test]
    fn counter_overflow_leaves_the_delivery_unknown() {
        let source = TonAddressString::try_from(ADDRESS).expect("test address must parse");
        let root = |skipped: serde_json::Value| {
            let mut root = transaction(ADDRESS, "396627", false, true, true, 0, 0);
            root["description"]["compute_ph"]["gas_used"] = serde_json::json!("3560");
            let action = &mut root["description"]["action"];
            action["tot_actions"] = serde_json::json!(1);
            action["skipped_actions"] = skipped;
            action["msgs_created"] = serde_json::json!(0);
            action["total_action_fees"] = serde_json::json!("1666");
            root
        };
        let composition = Some(RootComposition {
            total_action_fees: BigUint::from(1666_u32),
            gas_used: BigUint::from(3560_u32),
            storage_fees: BigUint::default(),
        });
        for value in [
            serde_json::json!(65_536),
            serde_json::json!(u64::MAX),
            serde_json::json!("18446744073709551616"),
            serde_json::json!(1e20),
        ] {
            let parsed = parse(&root(value.clone()), &source).expect("answer parses");
            assert_eq!(parsed.delivery, None, "{value}");
            assert_eq!(parsed.composition, composition, "{value}");
        }
        let parsed = parse(&root(serde_json::json!("65535")), &source).expect("answer parses");
        assert_eq!(
            parsed.delivery,
            Some(RootDelivery {
                total_actions: 1,
                skipped_actions: u16::MAX,
                messages_created: 0,
            })
        );
    }

    /// Usable counters decide the message creation even beside a missing or
    /// disagreeing `out_msgs` list; only without them does the list's length
    /// decide, and without either the creation is unknown, never "none".
    #[test]
    fn counters_decide_the_message_creation_before_the_output_list() {
        use MessageCreation::{Every, Nothing, Partial};

        let source = TonAddressString::try_from(ADDRESS).expect("test address must parse");
        let entry = serde_json::json!({ "source": ADDRESS, "destination": ADDRESS });
        let list = |length: usize| serde_json::Value::Array(vec![entry.clone(); length]);
        let root = |counters: Option<(u16, u16, u16)>, out_msgs: Option<serde_json::Value>| {
            let mut root = transaction(ADDRESS, "11", false, true, true, 0, 0);
            if let Some((total, skipped, created)) = counters {
                let action = &mut root["description"]["action"];
                action["tot_actions"] = total.into();
                action["skipped_actions"] = skipped.into();
                action["msgs_created"] = created.into();
            }
            if let Some(out_msgs) = out_msgs {
                root["out_msgs"] = out_msgs;
            }
            root
        };
        // Counters, output list, message count and the expected creation.
        let rows = [
            (Some((1, 0, 1)), Some(list(1)), 1, Some(Every)),
            (Some((1, 0, 1)), None, 1, Some(Every)),
            (
                Some((1, 0, 1)),
                Some(serde_json::json!("x")),
                1,
                Some(Every),
            ),
            (Some((1, 0, 1)), Some(list(0)), 1, Some(Every)),
            (Some((1, 1, 0)), Some(list(1)), 1, Some(Nothing)),
            (Some((1, 1, 0)), None, 1, Some(Nothing)),
            (Some((1, 1, 1)), Some(list(1)), 1, Some(Partial)),
            (Some((2, 1, 1)), Some(list(1)), 2, Some(Partial)),
            (Some((2, 0, 2)), Some(list(2)), 2, Some(Every)),
            (Some((2, 2, 0)), Some(list(0)), 2, Some(Nothing)),
            (Some((1, 0, 1)), Some(list(1)), 2, Some(Partial)),
            (None, Some(list(1)), 1, Some(Every)),
            (None, Some(list(0)), 1, Some(Nothing)),
            (None, Some(list(2)), 2, Some(Every)),
            (None, Some(list(1)), 2, Some(Partial)),
            (None, Some(list(0)), 2, Some(Nothing)),
            (None, Some(list(2)), 1, Some(Partial)),
            (None, None, 1, None),
            (None, Some(serde_json::Value::Null), 1, None),
            (None, Some(serde_json::json!({ "0": entry })), 1, None),
            (None, Some(serde_json::json!(1)), 1, None),
            (None, Some(serde_json::json!("[]")), 1, None),
        ];
        for (counters, out_msgs, messages, expected) in rows {
            let label = format!("{counters:?} {out_msgs:?} {messages}");
            let parsed = parse(&root(counters, out_msgs), &source).expect("answer parses");
            assert_eq!(parsed.message_creation(messages), expected, "{label}");
        }

        // Unusable counters fall back to the list exactly like absent ones.
        for counter in [
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("one"),
            serde_json::json!(65_536),
            serde_json::json!("18446744073709551616"),
            serde_json::Value::Null,
        ] {
            for (out_msgs, expected) in [
                (Some(list(1)), Some(Every)),
                (Some(list(0)), Some(Nothing)),
                (None, None),
            ] {
                let mut root = root(Some((1, 0, 1)), out_msgs);
                root["description"]["action"]["msgs_created"] = counter.clone();
                let parsed = parse(&root, &source).expect("answer parses");
                assert_eq!(parsed.delivery, None, "{counter}");
                assert_eq!(parsed.message_creation(1), expected, "{counter}");
            }
        }
    }

    fn parse(
        root: &serde_json::Value,
        source: &TonAddressString,
    ) -> Result<EvaluatedEmulation, DomainError> {
        parse_emulation(
            &serde_json::to_vec(&serde_json::json!({
                "mc_block_seqno": 17,
                "trace": { "tx_hash": "root" },
                "transactions": { "root": root },
                "is_incomplete": false,
            }))
            .expect("fixture must serialize"),
            source,
        )
    }

    #[test]
    fn parses_fees_and_detects_a_failed_child_transaction() {
        let source = TonAddressString::try_from(ADDRESS).expect("test address must parse");
        let child = "0:2222222222222222222222222222222222222222222222222222222222222222";
        let parsed = parse_emulation(
            serde_json::to_vec(&serde_json::json!({
                "mc_block_seqno": 17,
                "trace": { "tx_hash": "root", "children": [] },
                "transactions": {
                    "root": transaction(ADDRESS, "11", false, true, true, 0, 0),
                    "child": transaction(child, "7", true, false, false, 32, 37),
                },
                "rand_seed": "seed",
                "is_incomplete": true,
            }))
            .expect("fixture must serialize")
            .as_slice(),
            &source,
        )
        .expect("fixture must parse");

        assert!(parsed.wallet_succeeded);
        assert_eq!(parsed.summary.mc_block_seqno, 17);
        assert_eq!(
            parsed.summary.wallet_fees_nanograms,
            UnsignedDecimalString::from(11_u64)
        );
        assert_eq!(
            parsed.summary.trace_fees_nanograms,
            UnsignedDecimalString::from(18_u64)
        );
        assert_eq!(parsed.summary.transaction_count, 2);
        assert_eq!(parsed.summary.transactions.len(), 2);
        assert!(parsed.summary.transactions[0].is_root);
        assert!(parsed.summary.transactions[0].succeeded);
        assert_eq!(parsed.summary.transactions[0].account, source);
        assert!(!parsed.summary.transactions[1].is_root);
        assert!(!parsed.summary.transactions[1].succeeded);
        assert_eq!(parsed.summary.transactions[1].account.as_str(), child);
        assert!(!parsed.summary.trace_succeeded);
        assert!(parsed.summary.is_incomplete);
    }

    #[test]
    fn returns_validated_high_level_actions() {
        let source = TonAddressString::try_from(ADDRESS).expect("test address must parse");
        let action_id = base64::engine::general_purpose::STANDARD.encode([3_u8; 32]);
        let transaction_hash = base64::engine::general_purpose::STANDARD.encode([4_u8; 32]);
        let parsed = parse_emulation(
            serde_json::to_vec(&serde_json::json!({
                "mc_block_seqno": 17,
                "trace": { "tx_hash": "root" },
                "transactions": {
                    "root": transaction(ADDRESS, "11", false, true, true, 0, 0),
                },
                "actions": [{
                    "action_id": action_id,
                    "type": "ton_transfer",
                    "success": true,
                    "accounts": [ADDRESS],
                    "transactions": [transaction_hash],
                    "details": { "value": "7", "destination": ADDRESS }
                }],
                "is_incomplete": false,
            }))
            .expect("fixture must serialize")
            .as_slice(),
            &source,
        )
        .expect("fixture must parse");

        assert_eq!(parsed.summary.actions.len(), 1);
        let action = &parsed.summary.actions[0];
        assert_eq!(action.kind.as_str(), "ton_transfer");
        assert!(action.succeeded);
        assert_eq!(action.accounts[0].as_str(), ADDRESS);
        assert_eq!(action.action_id.as_str(), action_id);
        assert_eq!(action.transaction_hashes[0].as_str(), transaction_hash);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&action.details_json)
                .expect("details must remain valid JSON"),
            serde_json::json!({ "value": "7", "destination": ADDRESS })
        );
    }

    #[test]
    fn nonzero_compute_and_action_codes_reject_even_inconsistent_success_flags() {
        let source = TonAddressString::try_from(ADDRESS).expect("test address must parse");

        for (compute_exit_code, action_result_code) in [(33, 0), (0, 34)] {
            let parsed = parse_emulation(
                serde_json::to_vec(&serde_json::json!({
                    "mc_block_seqno": 17,
                    "trace": { "tx_hash": "root" },
                    "transactions": {
                        "root": transaction(
                            ADDRESS,
                            "11",
                            false,
                            true,
                            true,
                            compute_exit_code,
                            action_result_code,
                        ),
                    },
                    "is_incomplete": false,
                }))
                .expect("fixture must serialize")
                .as_slice(),
                &source,
            )
            .expect("fixture must parse");

            assert!(!parsed.wallet_succeeded);
        }
    }

    #[test]
    fn tvm_alternative_success_exit_code_is_accepted() {
        let source = TonAddressString::try_from(ADDRESS).expect("test address must parse");
        let parsed = parse_emulation(
            serde_json::to_vec(&serde_json::json!({
                "mc_block_seqno": 17,
                "trace": { "tx_hash": "root" },
                "transactions": {
                    "root": transaction(ADDRESS, "11", false, true, true, 1, 0),
                },
                "is_incomplete": false,
            }))
            .expect("fixture must serialize")
            .as_slice(),
            &source,
        )
        .expect("fixture must parse");

        assert!(parsed.wallet_succeeded);
    }

    #[test]
    fn recognizes_the_provider_message_not_accepted_diagnostic() {
        let error = diagnostic("TVM execution error: External message was not accepted");

        assert!(is_message_not_accepted(&error));
        assert!(!is_message_not_accepted(&diagnostic(
            "external message failed for another reason"
        )));
        assert!(!is_message_not_accepted(&diagnostic(
            "internal message was not accepted"
        )));
    }

    #[test]
    fn optional_transaction_phases_reject_each_explicit_failure_independently() {
        let successful = emulated_transaction(Some((true, 0)), Some((true, 0)));
        assert!(transaction_succeeded(&successful, false));
        assert!(transaction_succeeded(&successful, true));

        let compute_failed = emulated_transaction(Some((false, 0)), Some((true, 0)));
        assert!(!transaction_succeeded(&compute_failed, false));

        let action_failed = emulated_transaction(Some((true, 0)), Some((false, 0)));
        assert!(!transaction_succeeded(&action_failed, false));
    }

    fn diagnostic(message: &str) -> DomainError {
        DomainError {
            code: ErrorCode::HttpRejected,
            category: ErrorCategory::ProviderProtocol,
            retry: RetryAdvice::None,
            developer_message: message.to_owned(),
            provider_status: Some(422),
            retry_after_ms: None,
            host_kind: None,
        }
    }

    fn emulated_transaction(
        compute: Option<(bool, i32)>,
        action: Option<(bool, i32)>,
    ) -> EmulatedTransaction {
        EmulatedTransaction {
            account: ADDRESS.to_owned(),
            total_fees: "0".to_owned(),
            description: EmulatedTransactionDescription {
                aborted: Some(false),
                compute_ph: compute.map(|(success, exit_code)| EmulatedComputePhase {
                    success: Some(success),
                    exit_code: Some(exit_code),
                    gas_used: serde_json::Value::Null,
                }),
                action: action.map(|(success, result_code)| EmulatedActionPhase {
                    success: Some(success),
                    result_code: Some(result_code),
                    tot_actions: serde_json::Value::Null,
                    skipped_actions: serde_json::Value::Null,
                    msgs_created: serde_json::Value::Null,
                    total_action_fees: serde_json::Value::Null,
                    total_fwd_fees: serde_json::Value::Null,
                }),
                storage_ph: serde_json::Value::Null,
            },
            out_msgs: serde_json::Value::Null,
        }
    }

    #[test]
    fn rejects_a_trace_root_for_another_wallet() {
        let source = TonAddressString::try_from(ADDRESS).expect("test address must parse");
        let other = "0:2222222222222222222222222222222222222222222222222222222222222222";
        let body = serde_json::to_vec(&serde_json::json!({
            "mc_block_seqno": 17,
            "trace": { "tx_hash": "root" },
            "transactions": {
                "root": transaction(other, "1", false, true, true, 0, 0),
            },
            "is_incomplete": false,
        }))
        .expect("fixture must serialize");

        let error = parse_emulation(&body, &source).expect_err("wrong source must fail");
        assert_eq!(error.code, ErrorCode::InvalidProviderResponse);
        assert_eq!(
            error.developer_message,
            "emulation trace root belongs to another account"
        );
    }

    fn transaction(
        account: &str,
        total_fees: &str,
        aborted: bool,
        compute_success: bool,
        action_success: bool,
        exit_code: i32,
        result_code: i32,
    ) -> serde_json::Value {
        serde_json::json!({
            "account": account,
            "total_fees": total_fees,
            "description": {
                "type": "ord",
                "aborted": aborted,
                "compute_ph": { "success": compute_success, "exit_code": exit_code },
                "action": { "success": action_success, "result_code": result_code },
            }
        })
    }

    fn config(base: &str) -> WalletClientConfig {
        WalletClientConfig {
            record_id: NonEmptyString::try_from("record").expect("valid record identifier"),
            address: TonAddressString::try_from(ADDRESS).expect("valid TON address"),
            public_key: vec![0; 32],
            local_secret_ref: None,
            network: Network::Testnet,
            send_validity_seconds: 300,
            resolution_margin_seconds: 60,
            providers: ProviderConfig {
                toncenter_base_url: base.to_owned(),
                dns_root_address: None,
                request_timeout_ms: 15_000,
            },
        }
    }
}
