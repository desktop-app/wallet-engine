//! Preparation of alternative signed transfer delivery forms.

use crate::domain::{ProtectedSecretRead, SecretAccessReason, bounded_diagnostic};
use crate::transport::build_toncenter_v2_request;
use crate::wallet::send::FreshSendAccount;
use crate::wallet::transfer::{derive_source, prepare_transfer_pair};
use crate::{
    AccountStatus, PrepareTransferRequest, PreparedTransfer, SendIntent, SendRequest,
    WalletClientError,
};

use super::WalletClient;
use super::expiration::resolve_send_expiration;
use super::provider::parse_account;
use super::send_http::{build_seqno_request, parse_seqno};
use super::send_state::SensitiveBytes;
use super::state::{OperationFamily, ensure_running};

#[uniffi::export]
impl WalletClient {
    /// Signs external and internal delivery forms without submitting either one.
    ///
    /// The client fetches account state and `seqno` once, resolves one
    /// `valid_until`, and unlocks the protected phrase once. Both returned BOCs
    /// therefore share one `seqno` and are mutually exclusive
    /// delivery alternatives. This method does not read or write the send
    /// journal and does not submit either message.
    ///
    /// The external BOC signs the request's intent. The internal BOC signs
    /// [`PrepareTransferRequest::gasless_messages`] when given, otherwise the
    /// same intent.
    pub async fn prepare_transfer(
        &self,
        request: PrepareTransferRequest,
    ) -> Result<PreparedTransfer, WalletClientError> {
        let normal_requested = request
            .intent
            .exact_value_total_for_external()
            .map_err(WalletClientError::from)?;
        let gasless_intent = request.gasless_messages.map(|messages| SendIntent {
            expiration: request.intent.expiration.clone(),
            messages,
        });
        let gasless_requested = gasless_intent
            .as_ref()
            .map(SendIntent::exact_value_total)
            .transpose()
            .map_err(WalletClientError::from)?
            .flatten();
        // The server executes at most one form, so the largest exact total must fit.
        let requested = normal_requested.into_iter().chain(gasless_requested).max();
        let operation_id = request.operation_id.clone();
        let gasless_request = gasless_intent.map(|intent| SendRequest {
            operation_id: request.operation_id.clone(),
            force: false,
            intent,
        });
        let send_request = SendRequest {
            operation_id: request.operation_id,
            force: false,
            intent: request.intent,
        };

        let (generation, config, expected_source, account_request, seqno_request, secret_request) = {
            let mut state = self.lock()?;
            ensure_running(&state)?;
            let secret_ref = state
                .config
                .local_secret_ref
                .clone()
                .ok_or(WalletClientError::LocalSigningUnavailable)?;
            if state.active_send.is_some() || state.active_resolution.is_some() {
                return Err(WalletClientError::SendAlreadyInProgress);
            }

            state.resolution_generation = state
                .resolution_generation
                .checked_add(1)
                .ok_or(WalletClientError::IdentifierExhausted)?;
            let generation = state.resolution_generation;
            let config = state.config.clone();
            let expected_source = config.address.clone();
            let account_request = build_toncenter_v2_request(
                &config,
                state.allocate_request_id()?,
                "getAddressInformation",
                &[("address", config.address.as_str())],
            )?;
            let seqno_request = build_seqno_request(&config, state.allocate_request_id()?)?;
            state.active_resolution = Some((generation, Vec::new()));

            (
                generation,
                config,
                expected_source,
                account_request,
                seqno_request,
                ProtectedSecretRead {
                    secret_ref,
                    reason: SecretAccessReason::SignTransfer,
                    prompt: "Authenticate to prepare this wallet transaction".to_owned(),
                },
            )
        };

        let account = match self
            .execute_tracked_standalone_resolution_request(generation, &account_request)
            .await
        {
            Ok(result) => result
                .and_then(|body| parse_account(&body))
                .map_err(|error| {
                    self.fail_transfer_preparation(generation, error.developer_message)
                })?,
            Err(error) => {
                self.discard_transfer_preparation(generation);
                return Err(error);
            }
        };

        if let Some(requested_nanograms) = requested
            && requested_nanograms > account.balance_nanograms
        {
            let error = WalletClientError::InsufficientBalance {
                available_nanograms: account.balance_nanograms,
                requested_nanograms,
                operation_fee_nanograms: None,
                operation_spend_nanograms: None,
            };
            self.discard_transfer_preparation(generation);
            return Err(error);
        }

        let seqno = match account.status {
            AccountStatus::Active => match self
                .execute_tracked_standalone_resolution_request(generation, &seqno_request)
                .await
            {
                Ok(result) => result
                    .and_then(|body| parse_seqno(&body))
                    .map_err(|error| {
                        self.fail_transfer_preparation(generation, error.developer_message)
                    })?,
                Err(error) => {
                    self.discard_transfer_preparation(generation);
                    return Err(error);
                }
            },
            AccountStatus::Nonexistent | AccountStatus::Uninitialized => 0,
            status @ (AccountStatus::Frozen | AccountStatus::Unknown) => {
                self.discard_transfer_preparation(generation);
                return Err(WalletClientError::SendAccountUnavailable { status });
            }
        };
        let fresh = FreshSendAccount {
            status: account.status,
            seqno,
        };
        let valid_until = resolve_send_expiration(
            &send_request.intent.expiration,
            account.sync_utime,
            config.send_validity_seconds,
        )
        .map_err(|error| self.fail_transfer_preparation(generation, error.to_string()))?;

        let secret = SensitiveBytes::new(
            self.platform_host
                .read_protected_secret(secret_request)
                .await
                .map_err(|error| self.fail_transfer_preparation(generation, error.to_string()))?,
        );
        self.ensure_transfer_preparation_current(generation)?;

        let source = derive_source(secret.as_slice(), config.network).map_err(|_| {
            self.discard_transfer_preparation(generation);
            WalletClientError::InvalidProtectedSecret
        })?;
        if &source != expected_source.as_address() {
            return Err(self.fail_transfer_preparation(
                generation,
                "protected mnemonic does not belong to this wallet",
            ));
        }

        let (external, internal) = prepare_transfer_pair(
            secret.as_slice(),
            &config.record_id,
            &expected_source,
            config.network,
            &send_request,
            gasless_request.as_ref(),
            &fresh,
            valid_until,
        )
        .map_err(|error| {
            self.fail_transfer_preparation(
                generation,
                format!("failed to prepare transfer messages: {error}"),
            )
        })?;

        self.complete_transfer_preparation(generation)?;
        Ok(PreparedTransfer {
            operation_id,
            external_boc: external.signed_boc,
            internal_boc: internal.signed_boc,
            seqno,
            valid_until,
        })
    }
}

impl WalletClient {
    fn ensure_transfer_preparation_current(
        &self,
        generation: u64,
    ) -> Result<(), WalletClientError> {
        let state = self.lock()?;
        if state.is_current(OperationFamily::Resolution, generation) {
            Ok(())
        } else {
            Err(WalletClientError::StateUnavailable)
        }
    }

    fn complete_transfer_preparation(&self, generation: u64) -> Result<(), WalletClientError> {
        let mut state = self.lock()?;
        if !state.is_current(OperationFamily::Resolution, generation) {
            return Err(WalletClientError::StateUnavailable);
        }
        state.active_resolution = None;
        Ok(())
    }

    fn discard_transfer_preparation(&self, generation: u64) {
        if let Ok(mut state) = self.lock()
            && state.is_current(OperationFamily::Resolution, generation)
        {
            state.active_resolution = None;
        }
    }

    fn fail_transfer_preparation(
        &self,
        generation: u64,
        message: impl Into<String>,
    ) -> WalletClientError {
        self.discard_transfer_preparation(generation);
        WalletClientError::SendFailed {
            diagnostic: bounded_diagnostic(message.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::{Arc, Mutex};

    use ed25519_dalek::{Signature, VerifyingKey};
    use futures::executor::block_on;
    use ton::block_tlb::{CommonMsgInfo, Msg, StateInit};
    use ton::ton_core::cell::TonCell;
    use ton::ton_core::traits::tlb::TLB;
    use ton::ton_core::types::TonAddress;
    use ton::ton_core::types::tlb_core::TLBCoins;
    use ton::ton_wallet::{WalletExtMsgBody, WalletInternalSignedBody};

    use super::*;
    use crate::wallet::crypto::derive_wallet;
    use crate::{
        Boc, HttpHostError, HttpHostErrorKind, HttpMethod, HttpRequest, HttpRequestId,
        HttpResponse, JournalCompareExchange, JournalCompareExchangeResult, JournalHostError,
        JournalKey, JournalRecord, Network, NonEmptyString, ProtectedSecretHostError,
        ProtectedSecretRef, ProtectedSecretStore, ProviderConfig, SendAmount, SendExpiration,
        SendIntent, SendMessage, SendMessageBody, TonAddressString, UnsignedDecimalString,
        WalletClientConfig, WalletHttpHost, WalletPlatformHost,
    };

    const MNEMONIC: &str =
        "notice tortoise soup strong gun divide offer process salon siren general carry";
    const DESTINATION: &str = "0:2222222222222222222222222222222222222222222222222222222222222222";

    /// Records every provider request and answers it as offline.
    struct OfflineHost {
        requests: Mutex<Vec<HttpRequest>>,
    }

    impl OfflineHost {
        fn request_count(&self) -> usize {
            self.requests.lock().expect("request lock").len()
        }
    }

    #[async_trait::async_trait]
    impl WalletHttpHost for OfflineHost {
        async fn execute_http(&self, request: HttpRequest) -> Result<HttpResponse, HttpHostError> {
            self.requests.lock().expect("request lock").push(request);
            Err(HttpHostError::Failed {
                kind: HttpHostErrorKind::Offline,
                diagnostic: "scripted offline".to_owned(),
            })
        }

        async fn cancel_http(&self, _request_id: HttpRequestId) {}
    }

    /// Records protected-secret reads; transfer preparation uses no other call.
    struct SecretHost {
        reasons: Mutex<Vec<SecretAccessReason>>,
    }

    impl SecretHost {
        fn read_count(&self) -> usize {
            self.reasons.lock().expect("reason lock").len()
        }

        fn reasons(&self) -> Vec<SecretAccessReason> {
            self.reasons.lock().expect("reason lock").clone()
        }
    }

    #[async_trait::async_trait]
    impl WalletPlatformHost for SecretHost {
        async fn read_protected_secret(
            &self,
            request: ProtectedSecretRead,
        ) -> Result<Vec<u8>, ProtectedSecretHostError> {
            self.reasons
                .lock()
                .expect("reason lock")
                .push(request.reason);
            Ok(MNEMONIC.as_bytes().to_vec())
        }

        async fn store_protected_secret(
            &self,
            _request: ProtectedSecretStore,
        ) -> Result<(), ProtectedSecretHostError> {
            panic!("not used by transfer preparation")
        }

        async fn delete_protected_secret(
            &self,
            _secret_ref: ProtectedSecretRef,
        ) -> Result<(), ProtectedSecretHostError> {
            panic!("not used by transfer preparation")
        }

        async fn load_journal(
            &self,
            _key: JournalKey,
        ) -> Result<Option<JournalRecord>, JournalHostError> {
            panic!("not used by transfer preparation")
        }

        async fn compare_exchange_journal(
            &self,
            _mutation: JournalCompareExchange,
        ) -> Result<JournalCompareExchangeResult, JournalHostError> {
            panic!("not used by transfer preparation")
        }
    }

    fn client_config() -> WalletClientConfig {
        let wallet = derive_wallet(MNEMONIC, Network::Testnet).expect("wallet derives");
        WalletClientConfig {
            record_id: NonEmptyString::try_from("prepare-transfer-test").expect("record ID"),
            address: TonAddressString::from_address(&wallet.address, Network::Testnet),
            public_key: wallet.key_pair.public_key.to_vec(),
            local_secret_ref: Some(ProtectedSecretRef {
                value: "wallet-secret".to_owned(),
            }),
            network: Network::Testnet,
            send_validity_seconds: 300,
            resolution_margin_seconds: 60,
            providers: ProviderConfig {
                toncenter_base_url: "https://provider.example".to_owned(),
                dns_root_address: None,
                request_timeout_ms: 15_000,
            },
        }
    }

    /// Builds a one-message preparation request naming `send_mode`.
    fn request(send_mode: Option<i32>) -> PrepareTransferRequest {
        PrepareTransferRequest {
            operation_id: NonEmptyString::try_from("prepare-transfer").expect("operation ID"),
            intent: SendIntent {
                expiration: SendExpiration::EngineDefault,
                messages: vec![SendMessage {
                    destination: TonAddressString::try_from(DESTINATION).expect("destination"),
                    amount: SendAmount::exact("1").expect("amount"),
                    body: SendMessageBody::Empty,
                    bounce: false,
                    state_init: None,
                    send_mode,
                }],
            },
            gasless_messages: None,
        }
    }

    /// Refuses a served mode before any provider request or secret read.
    #[test]
    fn unsupported_send_modes_are_refused_before_provider_or_secret_access() {
        let http = Arc::new(OfflineHost {
            requests: Mutex::new(Vec::new()),
        });
        let platform = Arc::new(SecretHost {
            reasons: Mutex::new(Vec::new()),
        });
        let client = WalletClient::new(client_config(), http.clone(), platform.clone())
            .expect("client builds");

        for (mode, diagnostic) in [
            (1, "an external wallet message needs flag 2 (ignore errors)"),
            (256, "the mode does not fit the wallet action's 8-bit field"),
        ] {
            let error = block_on(client.prepare_transfer(request(Some(mode))))
                .expect_err("the mode is refused");

            assert_eq!(
                error,
                WalletClientError::UnsupportedSendMode {
                    mode,
                    diagnostic: diagnostic.to_owned(),
                }
            );
            assert_eq!(
                error.to_string(),
                format!("send mode {mode} is not supported: {diagnostic}")
            );
            assert_eq!(http.request_count(), 0, "mode {mode}");
            assert_eq!(platform.read_count(), 0, "mode {mode}");
        }

        // Control: an accepted mode reaches the provider, which is offline, and
        // the refusals above left no preparation in progress.
        let error = block_on(client.prepare_transfer(request(Some(3))))
            .expect_err("the offline provider fails the preparation");
        assert!(
            !matches!(error, WalletClientError::UnsupportedSendMode { .. }),
            "{error:?}"
        );
        assert_eq!(http.request_count(), 1);
        assert_eq!(platform.read_count(), 0);
    }

    const DESTINATION_B: &str =
        "0:3333333333333333333333333333333333333333333333333333333333333333";
    const DESTINATION_C: &str =
        "0:4444444444444444444444444444444444444444444444444444444444444444";
    const OPERATION: &str = "prepare-distinct";
    /// Fixed expiry of the explicit-expiration preparations.
    const VALID_UNTIL: u64 = 1_900_000_000;
    const MISSING_IGNORE_ERRORS: &str = "an external wallet message needs flag 2 (ignore errors)";

    /// A provider call that transfer preparation is expected to make.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ProviderCall {
        /// `getAddressInformation` for the configured wallet.
        Account,
        /// The JSON-RPC `runGetMethod` read of the configured wallet's `seqno`.
        Seqno,
    }

    /// Answers the configured wallet's account read as an active account with
    /// `balance` at provider time 1 and its `seqno` read as 42. Every other
    /// request fails; all requests are recorded exactly.
    struct PreparationHost {
        address: String,
        balance: u64,
        requests: Mutex<Vec<HttpRequest>>,
    }

    impl PreparationHost {
        fn new(config: &WalletClientConfig, balance: u64) -> Self {
            Self {
                address: config.address.as_str().to_owned(),
                balance,
                requests: Mutex::new(Vec::new()),
            }
        }

        /// Classifies each recorded request in order; `None` is unexpected.
        fn calls(&self) -> Vec<Option<ProviderCall>> {
            self.requests
                .lock()
                .expect("request lock")
                .iter()
                .map(|request| self.classify(request))
                .collect()
        }

        fn classify(&self, request: &HttpRequest) -> Option<ProviderCall> {
            let url = url::Url::parse(&request.url).ok()?;
            if url.host_str() != Some("provider.example") {
                return None;
            }
            match (request.method, url.path()) {
                (HttpMethod::Get, "/api/v2/getAddressInformation") => {
                    let query = url.query_pairs().into_owned().collect::<Vec<_>>();
                    (query == [("address".to_owned(), self.address.clone())])
                        .then_some(ProviderCall::Account)
                }
                (HttpMethod::Post, "/api/v2/jsonRPC") => {
                    let body: serde_json::Value = serde_json::from_slice(&request.body).ok()?;
                    (body["method"] == "runGetMethod"
                        && body["params"]["method"] == "seqno"
                        && body["params"]["address"] == self.address.as_str())
                    .then_some(ProviderCall::Seqno)
                }
                _ => None,
            }
        }
    }

    #[async_trait::async_trait]
    impl WalletHttpHost for PreparationHost {
        async fn execute_http(&self, request: HttpRequest) -> Result<HttpResponse, HttpHostError> {
            self.requests
                .lock()
                .expect("request lock")
                .push(request.clone());
            let body = match self.classify(&request) {
                Some(ProviderCall::Account) => serde_json::json!({
                    "ok": true,
                    "result": {
                        "balance": self.balance.to_string(),
                        "state": "active",
                        "sync_utime": 1
                    }
                }),
                Some(ProviderCall::Seqno) => serde_json::json!({
                    "ok": true,
                    "result": { "exit_code": 0, "stack": [["num", "0x2a"]] }
                }),
                None => {
                    return Err(HttpHostError::Failed {
                        kind: HttpHostErrorKind::Other,
                        diagnostic: "unexpected scripted request".to_owned(),
                    });
                }
            };
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&body).expect("response JSON"),
                final_url: request.url,
            })
        }

        async fn cancel_http(&self, _request_id: HttpRequestId) {}
    }

    /// A client over a fresh `PreparationHost` and recording `SecretHost`.
    struct ScriptedClient {
        client: Arc<WalletClient>,
        http: Arc<PreparationHost>,
        platform: Arc<SecretHost>,
    }

    impl ScriptedClient {
        fn new(balance: u64) -> Self {
            let config = client_config();
            let http = Arc::new(PreparationHost::new(&config, balance));
            let platform = Arc::new(SecretHost {
                reasons: Mutex::new(Vec::new()),
            });
            let client =
                WalletClient::new(config, http.clone(), platform.clone()).expect("client builds");
            Self {
                client,
                http,
                platform,
            }
        }

        fn prepare(
            &self,
            request: PrepareTransferRequest,
        ) -> Result<PreparedTransfer, WalletClientError> {
            block_on(self.client.prepare_transfer(request))
        }
    }

    /// Builds a preparation request with an optional gasless list.
    fn prepare_request(
        expiration: SendExpiration,
        messages: Vec<SendMessage>,
        gasless_messages: Option<Vec<SendMessage>>,
    ) -> PrepareTransferRequest {
        PrepareTransferRequest {
            operation_id: NonEmptyString::try_from(OPERATION).expect("operation ID"),
            intent: SendIntent {
                expiration,
                messages,
            },
            gasless_messages,
        }
    }

    /// A value-only message to `DESTINATION`: an exact value, or the whole
    /// balance for `None`, with an optional explicit mode.
    fn message(nanograms: Option<u64>, send_mode: Option<i32>) -> SendMessage {
        SendMessage {
            destination: TonAddressString::try_from(DESTINATION).expect("destination"),
            amount: nanograms.map_or(SendAmount::All, |nanograms| {
                SendAmount::exact(nanograms.to_string()).expect("amount")
            }),
            body: SendMessageBody::Empty,
            bounce: false,
            state_init: None,
            send_mode,
        }
    }

    /// One mode-less message per value; `None` is a whole-balance message.
    fn messages(nanograms: &[Option<u64>]) -> Vec<SendMessage> {
        nanograms
            .iter()
            .map(|nanograms| message(*nanograms, None))
            .collect()
    }

    /// A cell holding the 32-bit `bits` and references to `children`.
    fn cell(bits: u32, children: &[TonCell]) -> TonCell {
        let mut cell = TonCell::builder();
        cell.write_num(&bits, 32).expect("bits fit one cell");
        for child in children {
            cell.write_ref(child.clone()).expect("child reference fits");
        }
        cell.build().expect("cell builds")
    }

    /// One served message described by literals, independent of the signer.
    struct Literal {
        destination: &'static str,
        nanograms: u64,
        bounce: bool,
        /// The raw body cell's 32-bit opcode.
        opcode: u32,
        /// The code and data cells of an attached contract `StateInit`.
        init: Option<(TonCell, TonCell)>,
        mode: i32,
    }

    impl Literal {
        /// The engine message a caller builds from these literal fields.
        fn message(&self) -> SendMessage {
            SendMessage {
                destination: TonAddressString::try_from(self.destination)
                    .expect("literal destination"),
                amount: SendAmount::exact(self.nanograms.to_string()).expect("literal value"),
                body: SendMessageBody::RawPayload {
                    boc: Boc::try_from(cell(self.opcode, &[]).to_boc().expect("body encodes"))
                        .expect("body BOC"),
                },
                bounce: self.bounce,
                state_init: self.init.as_ref().map(|(code, data)| {
                    let state_init = StateInit::new(code.clone(), data.clone());
                    Boc::try_from(state_init.to_boc().expect("StateInit encodes"))
                        .expect("StateInit BOC")
                }),
                send_mode: Some(self.mode),
            }
        }

        /// Asserts that one decoded wallet action carries exactly these fields.
        fn assert_carried_by(&self, mode: u8, action: &Msg<TonCell>, label: &str) {
            assert_eq!(i32::from(mode), self.mode, "{label}: mode");
            let CommonMsgInfo::Int(info) = &action.info else {
                panic!("{label}: a wallet action must be an internal message");
            };
            let destination = TonAddress::from_str(self.destination).expect("literal address");
            assert_eq!(
                info.dst,
                destination.to_msg_address(),
                "{label}: destination"
            );
            assert_eq!(
                info.value.coins,
                TLBCoins::new(u128::from(self.nanograms)),
                "{label}: value"
            );
            assert_eq!(info.bounce, self.bounce, "{label}: bounce");
            assert_eq!(action.body.value, cell(self.opcode, &[]), "{label}: body");
            let Some((code, data)) = &self.init else {
                assert!(action.init.is_none(), "{label}: no StateInit was served");
                return;
            };
            let init = &action
                .init
                .as_ref()
                .unwrap_or_else(|| panic!("{label}: the action carries no StateInit"))
                .value;
            assert_eq!(init.split_depth, None, "{label}: split depth");
            assert_eq!(init.tick_tock, None, "{label}: tick-tock");
            assert_eq!(init.code.as_deref(), Some(code), "{label}: code");
            assert_eq!(init.data.as_deref(), Some(data), "{label}: data");
            assert!(init.library.is_empty(), "{label}: library");
        }
    }

    /// Delivery form of a signed wallet request.
    #[derive(Debug, Clone, Copy)]
    enum Delivery {
        External,
        Internal,
    }

    /// The wallet request decoded from one returned signed BOC.
    struct SignedRequest {
        seqno: u32,
        valid_until: u32,
        actions: Vec<(u8, Msg<TonCell>)>,
    }

    /// Decodes a returned BOC with the vendored readers alone.
    ///
    /// The envelope must be `delivery`'s kind, address the configured wallet
    /// and deploy nothing; the configured key must verify the request; each
    /// action message must be consumed completely.
    fn decode_signed_request(
        boc: &Boc,
        config: &WalletClientConfig,
        delivery: Delivery,
    ) -> SignedRequest {
        let root = TonCell::from_boc(boc.as_bytes().to_vec()).expect("signed BOC parses");
        let envelope = read_whole_message(&root);
        assert!(envelope.init.is_none(), "an active wallet is not deployed");
        let source = config.address.as_address();
        let mut parser = envelope.body.value.parser();
        let (body, signature, seqno, valid_until, modes, messages) = match delivery {
            Delivery::External => {
                let CommonMsgInfo::ExtIn(info) = &envelope.info else {
                    panic!("an external request must use an external envelope");
                };
                assert_eq!(info.dst, source.to_msg_address_int());
                let (request, signature) =
                    WalletExtMsgBody::read_signed(&mut parser).expect("external request decodes");
                let body = request.to_cell().expect("external request serializes");
                let WalletExtMsgBody {
                    valid_until,
                    msg_seqno,
                    msgs_modes,
                    msgs,
                    ..
                } = request;
                (body, signature, msg_seqno, valid_until, msgs_modes, msgs)
            }
            Delivery::Internal => {
                let CommonMsgInfo::Int(info) = &envelope.info else {
                    panic!("an internal request must use an internal envelope");
                };
                assert_eq!(info.dst, source.to_msg_address());
                let (request, signature) = WalletInternalSignedBody::read_signed(&mut parser)
                    .expect("internal request decodes");
                let body = request.to_cell().expect("internal request serializes");
                let WalletInternalSignedBody {
                    valid_until,
                    msg_seqno,
                    msgs_modes,
                    msgs,
                    ..
                } = request;
                (body, signature, msg_seqno, valid_until, msgs_modes, msgs)
            }
        };
        let public_key =
            <[u8; 32]>::try_from(config.public_key.as_slice()).expect("32-byte public key");
        VerifyingKey::from_bytes(&public_key)
            .expect("public key is valid")
            .verify_strict(
                body.cell_hash().expect("request hashes").as_slice(),
                &Signature::from_slice(&signature).expect("64-byte signature"),
            )
            .expect("the configured wallet key signs the request");
        assert_eq!(modes.len(), messages.len());
        SignedRequest {
            seqno,
            valid_until,
            actions: modes
                .into_iter()
                .zip(messages.iter().map(read_whole_message))
                .collect(),
        }
    }

    /// Reads one message cell and requires that nothing follows the message.
    fn read_whole_message(cell: &TonCell) -> Msg<TonCell> {
        let mut parser = cell.parser();
        let message = Msg::<TonCell>::read(&mut parser).expect("message decodes");
        parser
            .ensure_empty()
            .expect("message has no trailing bits or references");
        message
    }

    /// Asserts that a decoded request carries exactly `expected`, in order.
    fn assert_carries(request: &SignedRequest, expected: &[Literal], label: &str) {
        assert_eq!(
            request.actions.len(),
            expected.len(),
            "{label}: action count"
        );
        for (index, ((mode, action), literal)) in request.actions.iter().zip(expected).enumerate() {
            literal.assert_carried_by(*mode, action, &format!("{label}, action {index}"));
        }
    }

    /// Signs a gasless list that differs from the intent in every field.
    ///
    /// Each internal-only gasless mode is signed exactly beside a normal mode
    /// 2 or 3. The external form carries only the intent, the internal form
    /// only the list, and both come from one account and `seqno` resolution,
    /// one expiry and one secret read, without a journal call or submission.
    #[test]
    fn distinct_gasless_messages_are_signed_under_one_resolution_and_one_secret_read() {
        let config = client_config();
        let code = cell(0xc0de_c0de, &[cell(0x0000_0001, &[])]);
        let data = cell(0xda7a_da7a, &[cell(0x0000_0002, &[])]);
        let runs = [(0, 2), (1, 3), (16, 2), (17, 3)].map(|(gasless_mode, normal_mode)| {
            let normal = vec![Literal {
                destination: DESTINATION,
                nanograms: 1_000,
                bounce: false,
                opcode: 0x0a0a_0a0a,
                init: None,
                mode: normal_mode,
            }];
            let gasless = vec![
                Literal {
                    destination: DESTINATION_B,
                    nanograms: 700,
                    bounce: true,
                    opcode: 0x0b0b_0b0b,
                    init: Some((code.clone(), data.clone())),
                    mode: gasless_mode,
                },
                Literal {
                    destination: DESTINATION_C,
                    nanograms: 300,
                    bounce: false,
                    opcode: 0x0c0c_0c0c,
                    init: None,
                    mode: 18,
                },
            ];
            let scripted = ScriptedClient::new(1_000_000);
            let result = scripted.prepare(prepare_request(
                SendExpiration::Exact {
                    unix_timestamp: VALID_UNTIL,
                },
                normal.iter().map(Literal::message).collect(),
                Some(gasless.iter().map(Literal::message).collect()),
            ));
            let label = format!("gasless mode {gasless_mode} beside normal mode {normal_mode}");
            (label, normal, gasless, scripted, result)
        });
        let refused = runs
            .iter()
            .filter_map(|(label, _, _, _, result)| {
                result
                    .as_ref()
                    .err()
                    .map(|error| format!("{label}: {error}"))
            })
            .collect::<Vec<_>>();
        assert!(
            refused.is_empty(),
            "accepted modes were refused: {refused:#?}"
        );

        for (label, normal, gasless, scripted, result) in runs {
            let prepared = result.expect("both forms are signed");
            assert_eq!(prepared.operation_id.as_str(), OPERATION, "{label}");
            assert_eq!(prepared.seqno, 42, "{label}");
            assert_eq!(prepared.valid_until, 1_900_000_000, "{label}");
            for (boc, delivery, expected) in [
                (&prepared.external_boc, Delivery::External, &normal),
                (&prepared.internal_boc, Delivery::Internal, &gasless),
            ] {
                let label = format!("{label}, {delivery:?} form");
                let request = decode_signed_request(boc, &config, delivery);
                assert_eq!(request.seqno, 42, "{label}: seqno");
                assert_eq!(request.valid_until, 1_900_000_000, "{label}: expiry");
                assert_carries(&request, expected, &label);
            }
            assert_eq!(
                scripted.http.calls(),
                [Some(ProviderCall::Account), Some(ProviderCall::Seqno)],
                "{label}"
            );
            assert_eq!(
                scripted.platform.reasons(),
                [SecretAccessReason::SignTransfer],
                "{label}"
            );
        }
    }

    /// Without a list, and with a list equal to the intent, the public engine
    /// returns exactly the standalone external and internal signers' BOCs.
    #[test]
    fn omitted_and_equal_gasless_lists_keep_the_existing_pair() {
        let config = client_config();
        let account = FreshSendAccount {
            status: AccountStatus::Active,
            seqno: 42,
        };
        let exact = SendExpiration::Exact {
            unix_timestamp: VALID_UNTIL,
        };
        let cases = [
            (
                "mode-less exact values, engine expiry",
                SendExpiration::EngineDefault,
                301,
                messages(&[Some(1_000), Some(2_000)]),
            ),
            (
                "an exact value with mode 3",
                exact.clone(),
                1_900_000_000,
                vec![message(Some(1_000), Some(3))],
            ),
            (
                "a mode-less whole balance",
                exact,
                1_900_000_000,
                messages(&[None]),
            ),
        ];

        for (name, expiration, valid_until, messages) in cases {
            let request = SendRequest {
                operation_id: NonEmptyString::try_from(OPERATION).expect("operation ID"),
                force: false,
                intent: SendIntent {
                    expiration,
                    messages,
                },
            };
            let sign = |internal: bool| {
                let signer = if internal {
                    crate::wallet::transfer::prepare_internal_signed_transfer
                } else {
                    crate::wallet::transfer::prepare_transfer
                };
                signer(
                    MNEMONIC.as_bytes(),
                    &config.record_id,
                    &config.address,
                    config.network,
                    &request,
                    &account,
                    valid_until,
                )
                .expect("the standalone signer builds")
                .signed_boc
            };
            let (external, internal) = (sign(false), sign(true));

            for (list, gasless_messages) in [
                ("without a list", None),
                ("with an equal list", Some(request.intent.messages.clone())),
            ] {
                let label = format!("{name}, {list}");
                let scripted = ScriptedClient::new(1_000_000);
                let prepared = scripted
                    .prepare(PrepareTransferRequest {
                        operation_id: request.operation_id.clone(),
                        intent: request.intent.clone(),
                        gasless_messages,
                    })
                    .expect("both forms are signed");
                assert_eq!(prepared.external_boc, external, "{label}: external form");
                assert_eq!(prepared.internal_boc, internal, "{label}: internal form");
                assert_eq!(prepared.seqno, 42, "{label}");
                assert_eq!(prepared.valid_until, valid_until, "{label}");
                for (boc, delivery) in [
                    (&prepared.external_boc, Delivery::External),
                    (&prepared.internal_boc, Delivery::Internal),
                ] {
                    let signed = decode_signed_request(boc, &config, delivery);
                    assert_eq!(signed.seqno, 42, "{label}, {delivery:?}");
                    assert_eq!(
                        u64::from(signed.valid_until),
                        valid_until,
                        "{label}, {delivery:?}"
                    );
                }
                assert_eq!(
                    scripted.http.calls(),
                    [Some(ProviderCall::Account), Some(ProviderCall::Seqno)],
                    "{label}"
                );
                assert_eq!(
                    scripted.platform.reasons(),
                    [SecretAccessReason::SignTransfer],
                    "{label}"
                );
            }
        }
    }

    /// Refuses an invalid gasless list, or an invalid intent beside any list,
    /// by name before any provider request or secret read.
    #[test]
    fn gasless_lists_are_refused_before_provider_or_secret_access() {
        let http = Arc::new(OfflineHost {
            requests: Mutex::new(Vec::new()),
        });
        let platform = Arc::new(SecretHost {
            reasons: Mutex::new(Vec::new()),
        });
        let client = WalletClient::new(client_config(), http.clone(), platform.clone())
            .expect("client builds");
        let exact = |mode| message(Some(1), mode);
        let refused_mode = |mode, diagnostic: &str| WalletClientError::UnsupportedSendMode {
            mode,
            diagnostic: diagnostic.to_owned(),
        };
        let cases = [
            (
                "normal mode 1 beside a valid list",
                exact(Some(1)),
                vec![exact(Some(1))],
                refused_mode(1, MISSING_IGNORE_ERRORS),
            ),
            (
                "gasless mode 128",
                exact(Some(3)),
                vec![exact(Some(128))],
                refused_mode(
                    128,
                    "flag 128 would send the whole balance instead of the message value",
                ),
            ),
            (
                "gasless mode 256",
                exact(Some(3)),
                vec![exact(Some(256))],
                refused_mode(256, "the mode does not fit the wallet action's 8-bit field"),
            ),
            (
                "an empty gasless list",
                exact(None),
                Vec::new(),
                WalletClientError::InvalidSendRequest,
            ),
            (
                "256 gasless messages",
                exact(None),
                vec![exact(None); 256],
                WalletClientError::InvalidSendRequest,
            ),
            (
                "a whole-balance gasless message beside an exact one",
                exact(None),
                vec![message(None, None), exact(None)],
                WalletClientError::InvalidSendRequest,
            ),
            (
                "a whole-balance gasless message with mode 2",
                exact(None),
                vec![message(None, Some(2))],
                refused_mode(2, "a whole-balance transfer keeps its own send mode"),
            ),
            (
                "a refused third gasless message",
                exact(None),
                vec![exact(Some(0)), exact(Some(17)), exact(Some(64))],
                refused_mode(
                    64,
                    "flag 64 would add the remaining inbound value to the message value",
                ),
            ),
            (
                "both lists refused",
                exact(Some(17)),
                vec![exact(Some(128))],
                refused_mode(17, MISSING_IGNORE_ERRORS),
            ),
        ];

        for (name, normal, gasless, expected) in cases {
            let request =
                prepare_request(SendExpiration::EngineDefault, vec![normal], Some(gasless));
            let error = block_on(client.prepare_transfer(request)).expect_err(name);
            assert_eq!(error, expected, "{name}");
            assert_eq!(http.request_count(), 0, "{name}");
            assert_eq!(platform.read_count(), 0, "{name}");
        }

        // Control: valid lists with internal-only gasless modes reach the
        // offline provider once, and no refusal left a preparation in progress.
        let request = prepare_request(
            SendExpiration::EngineDefault,
            vec![exact(Some(3))],
            Some(vec![exact(Some(0)), exact(Some(17))]),
        );
        let error = block_on(client.prepare_transfer(request))
            .expect_err("the offline provider fails the preparation");
        assert!(
            !matches!(
                error,
                WalletClientError::UnsupportedSendMode { .. }
                    | WalletClientError::InvalidSendRequest
            ),
            "{error:?}"
        );
        assert_eq!(http.request_count(), 1);
        assert_eq!(platform.read_count(), 0);
    }

    /// One balance-table preparation; `None` values are whole-balance messages.
    struct BalanceRow {
        name: &'static str,
        normal: &'static [Option<u64>],
        gasless: &'static [Option<u64>],
        balance: u64,
        /// The total the refusal names, or `None` when both forms are signed.
        refused: Option<u64>,
    }

    const fn row(
        name: &'static str,
        normal: &'static [Option<u64>],
        gasless: &'static [Option<u64>],
        balance: u64,
        refused: Option<u64>,
    ) -> BalanceRow {
        BalanceRow {
            name,
            normal,
            gasless,
            balance,
            refused,
        }
    }

    /// What a preparation returned, the provider calls and the secret reads.
    type Observed = (
        Result<(), WalletClientError>,
        Vec<Option<ProviderCall>>,
        Vec<SecretAccessReason>,
    );

    /// Every exact alternative must fit the fresh balance on its own; the
    /// alternatives are never added, and a whole-balance form has no total.
    #[test]
    fn the_balance_rule_checks_every_exact_alternative() {
        let rows = [
            row(
                "gasless larger, at its total",
                &[Some(1_000)],
                &[Some(1_200), Some(800)],
                2_000,
                None,
            ),
            row(
                "gasless larger, one below",
                &[Some(1_000)],
                &[Some(1_200), Some(800)],
                1_999,
                Some(2_000),
            ),
            row(
                "normal larger, at its total",
                &[Some(1_500), Some(500)],
                &[Some(1_000)],
                2_000,
                None,
            ),
            row(
                "normal larger, one below",
                &[Some(1_500), Some(500)],
                &[Some(1_000)],
                1_999,
                Some(2_000),
            ),
            row(
                "exact normal, whole-balance gasless, at the total",
                &[Some(1_000)],
                &[None],
                1_000,
                None,
            ),
            row(
                "exact normal, whole-balance gasless, one below",
                &[Some(1_000)],
                &[None],
                999,
                Some(1_000),
            ),
            row(
                "whole-balance normal, exact gasless, at the total",
                &[None],
                &[Some(1_000)],
                1_000,
                None,
            ),
            row(
                "whole-balance normal, exact gasless, one below",
                &[None],
                &[Some(1_000)],
                999,
                Some(1_000),
            ),
            row(
                "whole balance in both forms at zero",
                &[None],
                &[None],
                0,
                None,
            ),
        ];
        let account = Some(ProviderCall::Account);
        let seqno = Some(ProviderCall::Seqno);
        let observe = |scripted: &ScriptedClient, result: Result<PreparedTransfer, _>| {
            (
                result.map(drop),
                scripted.http.calls(),
                scripted.platform.reasons(),
            )
        };
        let mut failures = Vec::new();

        for row in rows {
            let scripted = ScriptedClient::new(row.balance);
            let result = scripted.prepare(prepare_request(
                SendExpiration::EngineDefault,
                messages(row.normal),
                Some(messages(row.gasless)),
            ));
            let observed: Observed = observe(&scripted, result);
            let expected: Observed = row.refused.map_or_else(
                || {
                    (
                        Ok(()),
                        vec![account, seqno],
                        vec![SecretAccessReason::SignTransfer],
                    )
                },
                |requested| {
                    let error = WalletClientError::InsufficientBalance {
                        available_nanograms: UnsignedDecimalString::from(row.balance),
                        requested_nanograms: UnsignedDecimalString::from(requested),
                        operation_fee_nanograms: None,
                        operation_spend_nanograms: None,
                    };
                    (Err(error), vec![account], Vec::new())
                },
            );
            if observed != expected {
                failures.push(format!(
                    "{}: expected {expected:?}, observed {observed:?}",
                    row.name
                ));
                continue;
            }
            if row.refused.is_none() {
                continue;
            }

            // The refusal released the preparation: smaller values that fit
            // are signed on the same client.
            let retry = scripted.prepare(prepare_request(
                SendExpiration::EngineDefault,
                messages(&[Some(1)]),
                Some(messages(&[Some(1)])),
            ));
            let observed = observe(&scripted, retry);
            let expected: Observed = (
                Ok(()),
                vec![account, account, seqno],
                vec![SecretAccessReason::SignTransfer],
            );
            if observed != expected {
                failures.push(format!(
                    "{} retry: expected {expected:?}, observed {observed:?}",
                    row.name
                ));
            }
        }
        assert!(failures.is_empty(), "balance rows failed: {failures:#?}");
    }
}
