//! Pre-authorization transfer previews built from fresh provider state.

use num_bigint::BigUint;

use crate::domain::bounded_diagnostic;
use crate::transport::build_toncenter_v2_request;
use crate::wallet::send::FreshSendAccount;
use crate::wallet::transfer::{prepare_signed_boc, prepare_transfer_emulation};
use crate::{
    AccountStatus, Boc, DomainError, HttpRequest, HttpRequestId, SendAmount, SendBocRequest,
    SendEmulation, SendIntent, SendMessage, SendPreview, SendPreviewRequest, SendRequest,
    SignMessagePreview, TonAddressString, UnsignedDecimalString, WalletClientConfig,
    WalletClientError,
};

use super::WalletClient;
use super::emulation::{
    EvaluatedEmulation, MessageCreation, RootComposition, build_emulation_request,
    is_message_not_accepted, parse_emulation,
};
use super::expiration::resolve_send_expiration;
use super::provider::parse_account;
use super::send_http::{build_seqno_request, parse_seqno};
use super::state::{OperationFamily, ensure_running};

#[uniffi::export]
impl WalletClient {
    /// Emulates a transfer without reading the journal or protected secret.
    ///
    /// The engine fetches fresh account state and seqno, builds a complete
    /// Wallet message with a fake signature, and asks Toncenter to execute it.
    /// Calling [`Self::send`] later repeats the chain-state checks and builds a
    /// new message from fresh state before the real signature is created.
    pub async fn preview_send(
        &self,
        request: SendPreviewRequest,
    ) -> Result<SendPreview, WalletClientError> {
        let (
            generation,
            config,
            expected_source,
            account_request,
            seqno_request,
            emulation_request_id,
        ) = {
            let mut state = self.lock()?;
            ensure_running(&state)?;

            if state.active_send.is_some() {
                return Err(WalletClientError::SendAlreadyInProgress);
            }
            if state.active_preview.is_some() {
                return Err(WalletClientError::SendPreviewAlreadyInProgress);
            }

            state.preview_generation = state
                .preview_generation
                .checked_add(1)
                .ok_or(WalletClientError::IdentifierExhausted)?;
            let generation = state.preview_generation;
            let config = state.config.clone();
            let expected_source = config.address.clone();
            let account_request = build_toncenter_v2_request(
                &config,
                state.allocate_request_id()?,
                "getAddressInformation",
                &[("address", config.address.as_str())],
            )?;
            let seqno_request = build_seqno_request(&config, state.allocate_request_id()?)?;
            let emulation_request_id = state.allocate_request_id()?;

            state.active_preview = Some((generation, Vec::new()));

            (
                generation,
                config,
                expected_source,
                account_request,
                seqno_request,
                emulation_request_id,
            )
        };

        let account = self
            .execute_tracked_preview_request(generation, &account_request)
            .await?
            .and_then(|body| parse_account(&body))
            .map_err(|error| {
                self.preview_error(
                    generation,
                    WalletClientError::SendPreviewFailed {
                        diagnostic: bounded_diagnostic(error.developer_message),
                    },
                )
            })?;

        let available = account.balance_nanograms.clone();
        let requested = request
            .intent
            .exact_value_total_for_external()
            .map_err(|error| self.preview_error(generation, WalletClientError::from(error)))?;

        // A preview that asks for the operation's fee defers this refusal to
        // attempt the quote; any failure of that attempt keeps it, without a fee.
        let deferred_refusal = match &requested {
            Some(nanograms) if nanograms > &available => {
                let refusal = WalletClientError::InsufficientBalance {
                    available_nanograms: available.clone(),
                    requested_nanograms: nanograms.clone(),
                    operation_fee_nanograms: None,
                    operation_spend_nanograms: None,
                };
                if !request.estimate_shortfall {
                    return Err(self.preview_error(generation, refusal));
                }
                Some(refusal)
            }
            Some(_) | None => None,
        };
        let refuse = |error| deferred_refusal.clone().unwrap_or(error);

        let seqno = match account.status {
            AccountStatus::Active => self
                .execute_tracked_preview_request(generation, &seqno_request)
                .await?
                .and_then(|body| parse_seqno(&body))
                .map_err(|error| {
                    self.preview_error(
                        generation,
                        refuse(WalletClientError::SendPreviewFailed {
                            diagnostic: bounded_diagnostic(error.developer_message),
                        }),
                    )
                })?,
            AccountStatus::Nonexistent | AccountStatus::Uninitialized => 0,
            status @ (AccountStatus::Frozen | AccountStatus::Unknown) => {
                return Err(self.preview_error(
                    generation,
                    refuse(WalletClientError::SendAccountUnavailable { status }),
                ));
            }
        };

        let provider_time = account.sync_utime;
        let valid_until = resolve_send_expiration(
            &request.intent.expiration,
            provider_time,
            config.send_validity_seconds,
        )
        .map_err(|error| {
            self.preview_error(
                generation,
                refuse(WalletClientError::SendPreviewFailed {
                    diagnostic: error.to_string(),
                }),
            )
        })?;

        let fresh = FreshSendAccount {
            status: account.status,
            seqno,
        };

        let boc = prepare_transfer_emulation(
            &expected_source,
            &config.public_key,
            config.network,
            &request,
            &fresh,
            valid_until,
        )
        .map_err(|error| {
            self.preview_error(
                generation,
                refuse(WalletClientError::SendPreviewFailed {
                    diagnostic: bounded_diagnostic(format!("failed to prepare preview: {error}")),
                }),
            )
        })?;

        let (emulation, operation_fee, operation_spend, undelivered) = match &requested {
            Some(nanograms) if request.estimate_shortfall => {
                let companion = || {
                    prepare_transfer_emulation(
                        &expected_source,
                        &config.public_key,
                        config.network,
                        &shortfall_companion(&request.intent, valid_until),
                        &fresh,
                        valid_until,
                    )
                    .ok()
                };
                match self
                    .quote_operation(
                        generation,
                        &config,
                        emulation_request_id,
                        &boc,
                        &request.intent.messages,
                        companion,
                    )
                    .await?
                {
                    Ok(OperationQuote::Created { emulation, spend }) => {
                        let fee = emulation.wallet_fees_nanograms.clone();
                        (emulation, Some(fee), Some(spend), None)
                    }
                    Ok(OperationQuote::Unusable(quote)) => {
                        return Err(
                            self.preview_error(generation, quote.refusal(&available, nanograms))
                        );
                    }
                    Err(error) => return Err(self.preview_error(generation, refuse(error))),
                }
            }
            Some(_) | None => {
                let evaluated = self
                    .emulate_preview_boc(
                        generation,
                        &config,
                        &expected_source,
                        emulation_request_id,
                        &boc,
                    )
                    .await?;
                let undelivered = delivery_refusal(&evaluated, request.intent.messages.len());
                (evaluated.summary, None, None, undelivered)
            }
        };

        if let Some(nanograms) = &requested {
            // Only a preview that asked for the operation's fee gets here
            // above the balance, with the fee and the spend of its created
            // operation.
            if let Some(refusal) = funds_refusal(
                &available,
                nanograms,
                &emulation.wallet_fees_nanograms,
                operation_fee,
                operation_spend.clone(),
            ) {
                return Err(self.preview_error(generation, refusal));
            }
        }
        // A default preview whose wallet did not create every message is
        // refused only after the funds checks above, which keep their outcome.
        if let Some(refusal) = undelivered {
            return Err(self.preview_error(generation, refusal));
        }

        let preview = SendPreview {
            messages: request.intent.messages,
            valid_until,
            message_boc_base64: boc,
            emulation,
            operation_spend_nanograms: operation_spend,
        };
        self.finish_preview(generation)?;
        Ok(preview)
    }

    /// Emulates an already signed external-message BOC without submitting it.
    ///
    /// The request is validated against the configured source and fresh wallet
    /// seqno and provider time. The exact BOC is sent only to the emulation
    /// endpoint; this operation does not read or write the journal and does not
    /// publish the message to the network. The operation identifier and force
    /// flag are ignored, so the same request can be reused with [`Self::send_boc`].
    pub async fn preview_send_boc(
        &self,
        request: SendBocRequest,
    ) -> Result<SendPreview, WalletClientError> {
        let (
            generation,
            config,
            expected_source,
            account_request,
            seqno_request,
            emulation_request_id,
        ) = {
            let mut state = self.lock()?;
            ensure_running(&state)?;

            if state.active_send.is_some() {
                return Err(WalletClientError::SendAlreadyInProgress);
            }
            if state.active_preview.is_some() {
                return Err(WalletClientError::SendPreviewAlreadyInProgress);
            }

            state.preview_generation = state
                .preview_generation
                .checked_add(1)
                .ok_or(WalletClientError::IdentifierExhausted)?;
            let generation = state.preview_generation;
            let config = state.config.clone();
            let expected_source = config.address.clone();
            let account_request = build_toncenter_v2_request(
                &config,
                state.allocate_request_id()?,
                "getAddressInformation",
                &[("address", config.address.as_str())],
            )?;
            let seqno_request = build_seqno_request(&config, state.allocate_request_id()?)?;
            let emulation_request_id = state.allocate_request_id()?;

            state.active_preview = Some((generation, Vec::new()));

            (
                generation,
                config,
                expected_source,
                account_request,
                seqno_request,
                emulation_request_id,
            )
        };

        let prepared =
            prepare_signed_boc(&config.record_id, &expected_source, &request).map_err(|error| {
                self.preview_error(
                    generation,
                    WalletClientError::SendPreviewFailed {
                        diagnostic: bounded_diagnostic(format!("invalid prepared BOC: {error}")),
                    },
                )
            })?;

        let account = self
            .execute_tracked_preview_request(generation, &account_request)
            .await?
            .and_then(|body| parse_account(&body))
            .map_err(|error| {
                self.preview_error(
                    generation,
                    WalletClientError::SendPreviewFailed {
                        diagnostic: bounded_diagnostic(error.developer_message),
                    },
                )
            })?;

        let seqno = match account.status {
            AccountStatus::Active => self
                .execute_tracked_preview_request(generation, &seqno_request)
                .await?
                .and_then(|body| parse_seqno(&body))
                .map_err(|error| {
                    self.preview_error(
                        generation,
                        WalletClientError::SendPreviewFailed {
                            diagnostic: bounded_diagnostic(error.developer_message),
                        },
                    )
                })?,
            AccountStatus::Nonexistent | AccountStatus::Uninitialized => 0,
            status @ (AccountStatus::Frozen | AccountStatus::Unknown) => {
                return Err(self.preview_error(
                    generation,
                    WalletClientError::SendAccountUnavailable { status },
                ));
            }
        };
        if seqno != request.seqno {
            return Err(self.preview_error(
                generation,
                WalletClientError::SendPreviewFailed {
                    diagnostic: format!(
                        "prepared BOC seqno {} does not match current wallet seqno {seqno}",
                        request.seqno
                    ),
                },
            ));
        }

        let valid_until = resolve_send_expiration(
            &crate::SendExpiration::Exact {
                unix_timestamp: request.valid_until,
            },
            account.sync_utime,
            config.send_validity_seconds,
        )
        .map_err(|error| {
            self.preview_error(
                generation,
                WalletClientError::SendPreviewFailed {
                    diagnostic: error.to_string(),
                },
            )
        })?;

        // The signed BOC stays opaque, so no message count is checked here.
        let emulation = self
            .emulate_preview_boc(
                generation,
                &config,
                &expected_source,
                emulation_request_id,
                &prepared.signed_boc,
            )
            .await?
            .summary;

        let preview = SendPreview {
            messages: prepared.messages,
            valid_until,
            message_boc_base64: prepared.signed_boc,
            emulation,
            operation_spend_nanograms: None,
        };
        self.finish_preview(generation)?;
        Ok(preview)
    }

    /// Emulates the exact transfer fields supplied by a TON Connect request.
    ///
    /// The preview preserves the dApp validity boundary, payload, and
    /// destination `StateInit`. It does not consume the operation identifier.
    pub async fn preview_ton_connect(
        &self,
        request: SendRequest,
    ) -> Result<SendPreview, WalletClientError> {
        self.preview_send(SendPreviewRequest {
            intent: request.intent,
            estimate_shortfall: false,
        })
        .await
    }

    /// Validates an internal-message signing request from fresh public state.
    ///
    /// No wallet-paid fee estimate is returned because a relayer supplies the
    /// TON attached to the internal request. Signing repeats these checks and
    /// reads the protected secret only after host approval.
    pub async fn preview_sign_message(
        &self,
        request: SendPreviewRequest,
    ) -> Result<SignMessagePreview, WalletClientError> {
        let (generation, config, account_request) = {
            let mut state = self.lock()?;
            ensure_running(&state)?;
            if state.active_send.is_some() {
                return Err(WalletClientError::SendAlreadyInProgress);
            }
            if state.active_preview.is_some() {
                return Err(WalletClientError::SendPreviewAlreadyInProgress);
            }

            state.preview_generation = state
                .preview_generation
                .checked_add(1)
                .ok_or(WalletClientError::IdentifierExhausted)?;
            let generation = state.preview_generation;
            let config = state.config.clone();
            let account_request = build_toncenter_v2_request(
                &config,
                state.allocate_request_id()?,
                "getAddressInformation",
                &[("address", config.address.as_str())],
            )?;
            state.active_preview = Some((generation, Vec::new()));
            (generation, config, account_request)
        };

        let _ = request
            .intent
            .exact_value_total()
            .map_err(|error| self.preview_error(generation, WalletClientError::from(error)))?;
        let account = self
            .execute_tracked_preview_request(generation, &account_request)
            .await?
            .and_then(|body| parse_account(&body))
            .map_err(|error| {
                self.preview_error(
                    generation,
                    WalletClientError::SendPreviewFailed {
                        diagnostic: bounded_diagnostic(error.developer_message),
                    },
                )
            })?;
        if matches!(
            account.status,
            AccountStatus::Frozen | AccountStatus::Unknown
        ) {
            return Err(self.preview_error(
                generation,
                WalletClientError::SendAccountUnavailable {
                    status: account.status,
                },
            ));
        }
        let valid_until = resolve_send_expiration(
            &request.intent.expiration,
            account.sync_utime,
            config.send_validity_seconds,
        )
        .map_err(|error| {
            self.preview_error(
                generation,
                WalletClientError::SendPreviewFailed {
                    diagnostic: error.to_string(),
                },
            )
        })?;
        let preview = SignMessagePreview {
            messages: request.intent.messages,
            valid_until,
            needs_state_init: !matches!(account.status, AccountStatus::Active),
        };
        self.finish_preview(generation)?;
        Ok(preview)
    }

    /// Cancels the current send preview and its active provider request.
    pub async fn cancel_send_preview(&self) -> Result<(), WalletClientError> {
        let request_ids = {
            let mut state = self.lock()?;
            ensure_running(&state)?;
            state
                .active_preview
                .take()
                .map_or_else(Vec::new, |active| active.1)
        };

        for request_id in request_ids {
            self.transport.cancel(request_id).await;
        }

        Ok(())
    }
}

/// What a preview that asked for the operation's fee learned from emulating it.
enum OperationQuote {
    /// The wallet created every message and paid a positive root fee, which
    /// is the operation's fee in `emulation`, and the answer established the
    /// operation's `spend` beyond the message values.
    Created {
        emulation: SendEmulation,
        spend: UnsignedDecimalString,
    },
    /// The emulation cannot stand for the operation.
    Unusable(UnusableQuote),
}

/// An emulation of the exact operation that is not a successful preview.
struct UnusableQuote {
    /// This emulation's root wallet fee, which is not the operation's fee
    /// unless the wallet created every message.
    raw_fee: UnsignedDecimalString,
    /// The operation's fee, when the emulations established it.
    operation_fee: Option<UnsignedDecimalString>,
    /// The operation's spend beyond the message values, when the emulations
    /// established it; never without `operation_fee`.
    operation_spend: Option<UnsignedDecimalString>,
    /// The emulation error that stands when no funds check refuses.
    error: WalletClientError,
}

impl UnusableQuote {
    /// Resolves the preview with the funds checks of [`funds_refusal`], never
    /// as a success.
    ///
    /// An established spend decides like a created emulation's spend, and an
    /// established fee without one is compared like the default preview's
    /// fee; both are reported. Without either, the raw fee keeps only the
    /// refusal that the default preview would give and is never reported as
    /// the operation's fee. When no check refuses, the emulation error stands,
    /// even where the spend fits: the wallet did not create the messages.
    fn refusal(
        self,
        available: &UnsignedDecimalString,
        requested: &UnsignedDecimalString,
    ) -> WalletClientError {
        let Self {
            raw_fee,
            operation_fee,
            operation_spend,
            error,
        } = self;
        let fee = operation_fee.clone().unwrap_or(raw_fee);
        funds_refusal(available, requested, &fee, operation_fee, operation_spend).unwrap_or(error)
    }
}

/// The funds refusal of an emulated exact-value preview, if any.
///
/// A value above the balance is refused first. With `operation_spend`, the
/// operation's spend beyond the value that the preview established, the
/// value plus that spend must fit the balance, equality included: exactly
/// then can the wallet create the messages. Without it, exact sends must
/// leave a positive remainder after `fee`, the emulated wallet fee that the
/// check compares; use `SendAmount::All` to drain the wallet with
/// carry-all-balance mode instead. Either refusal reports `operation_fee`
/// and `operation_spend`, the operation's fee and spend when the preview
/// established them.
fn funds_refusal(
    available: &UnsignedDecimalString,
    requested: &UnsignedDecimalString,
    fee: &UnsignedDecimalString,
    operation_fee: Option<UnsignedDecimalString>,
    operation_spend: Option<UnsignedDecimalString>,
) -> Option<WalletClientError> {
    if requested > available {
        return Some(WalletClientError::InsufficientBalance {
            available_nanograms: available.clone(),
            requested_nanograms: requested.clone(),
            operation_fee_nanograms: operation_fee,
            operation_spend_nanograms: operation_spend,
        });
    }
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "UnsignedDecimalString uses arbitrary-precision BigUint addition"
    )]
    let refused = match &operation_spend {
        Some(spend) => &(requested + spend) > available,
        None => &(requested + fee) >= available,
    };
    refused.then(|| WalletClientError::InsufficientBalanceForFees {
        available_nanograms: available.clone(),
        requested_nanograms: requested.clone(),
        estimated_fee_nanograms: fee.clone(),
        operation_fee_nanograms: operation_fee,
        operation_spend_nanograms: operation_spend,
    })
}

/// What the wallet spends beyond the exact values of `messages`, priced
/// from `created`, an emulation in which the wallet created every one of
/// them, and `fee`, the operation's root wallet fee.
///
/// The action phase keeps the first part of each message's forwarding fee,
/// A (`total_action_fees`), inside the root fee; the rest travels with the
/// message. With send mode +1 the wallet pays the whole forwarding fee T
/// (`total_fwd_fees`) beside the value, otherwise the value pays it, so the
/// spend is `fee - A + T` or `fee - A`. `None` mode is the engine's mode 3
/// for an exact value. The messages must share one fee kind among the
/// external modes 2, 3, 18 and 19, and A must be positive, within T and
/// within `fee`; otherwise, or for a zero spend, nothing is established.
fn operation_spend(
    fee: &UnsignedDecimalString,
    created: &EvaluatedEmulation,
    messages: &[SendMessage],
) -> Option<UnsignedDecimalString> {
    let pays_forwarding = |message: &SendMessage| match (&message.amount, message.send_mode) {
        (SendAmount::Exact { .. }, None) => Some(true),
        (SendAmount::Exact { .. }, Some(mode @ (2 | 3 | 18 | 19))) => Some(mode & 1 != 0),
        (SendAmount::Exact { .. } | SendAmount::All, _) => None,
    };
    let (first, rest) = messages.split_first()?;
    let pays = pays_forwarding(first)?;
    if rest
        .iter()
        .any(|message| pays_forwarding(message) != Some(pays))
    {
        return None;
    }
    let forwarding = created.forwarding.as_ref()?;
    let action = &forwarding.total_action_fees;
    let fee = fee.as_biguint();
    if action == &BigUint::default() || &forwarding.total_fwd_fees < action || fee < action {
        return None;
    }
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "the action fee is within the fee, which rules out BigUint underflow, and addition cannot overflow"
    )]
    let spend = if pays {
        fee - action + &forwarding.total_fwd_fees
    } else {
        fee - action
    };
    (spend != BigUint::default()).then(|| spend.into())
}

/// The zero-value companion of an exact-value operation.
///
/// Each message keeps its destination, body, `StateInit`, bounce flag and
/// send mode, with value 0; modes 2 and 18, which take forwarding fees from
/// the message value, become 3 and 19 so that a zero-value message pays them
/// from the balance. Neither change touches the cells outside the message
/// root, from which the network prices the action fee.
fn shortfall_companion(intent: &SendIntent, valid_until: u64) -> SendPreviewRequest {
    SendPreviewRequest {
        intent: SendIntent {
            expiration: crate::SendExpiration::Exact {
                unix_timestamp: valid_until,
            },
            messages: intent
                .messages
                .iter()
                .map(|message| SendMessage {
                    amount: SendAmount::Exact {
                        nanograms: UnsignedDecimalString::from(0_u64),
                    },
                    send_mode: match message.send_mode {
                        Some(2) => Some(3),
                        Some(18) => Some(19),
                        mode => mode,
                    },
                    ..message.clone()
                })
                .collect(),
        },
        estimate_shortfall: false,
    }
}

/// `total_fees(M) - total_action_fees(M) + total_action_fees(C)`, when the
/// companion C proves the action fee of the skipped messages of operation M.
///
/// Both answers already belong to the configured wallet. They must come from
/// one block, run the wallet successfully with equal gas and storage fees,
/// and M must have skipped every message that C created. Each root fee must
/// be positive and contain its own action fee. The result is never zero.
fn composite_fee(
    operation: &EvaluatedEmulation,
    companion: &EvaluatedEmulation,
    messages: usize,
) -> Option<UnsignedDecimalString> {
    let operation_parts = consistent_composition(operation)?;
    let companion_parts = consistent_composition(companion)?;
    let proved = operation.wallet_succeeded
        && companion.wallet_succeeded
        && operation
            .delivery
            .is_some_and(|delivery| delivery.skipped_all(messages))
        && companion
            .delivery
            .is_some_and(|delivery| delivery.created_all(messages))
        && companion.summary.mc_block_seqno == operation.summary.mc_block_seqno
        && companion_parts.gas_used == operation_parts.gas_used
        && companion_parts.storage_fees == operation_parts.storage_fees;
    if !proved {
        return None;
    }
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "a consistent composition rules out BigUint underflow and addition cannot overflow"
    )]
    let fee = operation.summary.wallet_fees_nanograms.as_biguint()
        - &operation_parts.total_action_fees
        + &companion_parts.total_action_fees;
    (fee != BigUint::default()).then(|| fee.into())
}

/// The root fee components of `emulation` when its root fee is positive and
/// contains the action fee; no other answer can price a message.
fn consistent_composition(emulation: &EvaluatedEmulation) -> Option<&RootComposition> {
    let parts = emulation.composition.as_ref()?;
    let total = emulation.summary.wallet_fees_nanograms.as_biguint();
    (total != &BigUint::default() && total >= &parts.total_action_fees).then_some(parts)
}

/// The refusal for an emulation in which the source wallet did not complete.
fn rejected_emulation(evaluated: &EvaluatedEmulation, diagnostic: &str) -> WalletClientError {
    WalletClientError::EmulationRejected {
        diagnostic: diagnostic.to_owned(),
        compute_exit_code: evaluated.compute_exit_code,
        action_result_code: evaluated.action_result_code,
    }
}

const CREATED_NONE: &str = "emulated wallet created none of the messages";
const CREATED_ONLY_SOME: &str = "emulated wallet created only some of the messages";
const DELIVERY_UNREPORTED: &str = "emulation did not report the wallet's message delivery";
const SPEND_UNPROVED: &str = "emulation did not establish the wallet's spend beyond the values";

/// The refusal of a default preview whose successful wallet transaction did
/// not create each of its `messages` outgoing messages, if any.
///
/// A skipped message alone does not prove insufficient funds, so this is an
/// emulation refusal; an answer that records the delivery nowhere fails.
fn delivery_refusal(evaluated: &EvaluatedEmulation, messages: usize) -> Option<WalletClientError> {
    match evaluated.message_creation(messages) {
        Some(MessageCreation::Every) => None,
        Some(MessageCreation::Nothing) => Some(rejected_emulation(evaluated, CREATED_NONE)),
        Some(MessageCreation::Partial) => Some(rejected_emulation(evaluated, CREATED_ONLY_SOME)),
        None => Some(WalletClientError::EmulationFailed {
            diagnostic: DELIVERY_UNREPORTED.to_owned(),
        }),
    }
}

impl WalletClient {
    /// Emulates `boc` for a preview and returns the emulation of a successful
    /// wallet transaction.
    ///
    /// Every error ends the preview: a provider, parse or wallet failure
    /// finishes it here, and after a lifecycle failure it has already ended.
    async fn emulate_preview_boc(
        &self,
        generation: u64,
        config: &WalletClientConfig,
        expected_source: &TonAddressString,
        emulation_request_id: HttpRequestId,
        boc: &Boc,
    ) -> Result<EvaluatedEmulation, WalletClientError> {
        let evaluated = self
            .evaluate_preview_boc(
                generation,
                config,
                expected_source,
                emulation_request_id,
                boc,
                None,
            )
            .await?
            .map_err(|error| self.preview_error(generation, error))?;

        if !evaluated.wallet_succeeded {
            return Err(self.preview_error(
                generation,
                rejected_emulation(
                    &evaluated,
                    "emulated transfer did not complete successfully",
                ),
            ));
        }

        Ok(evaluated)
    }

    /// Emulates one message for a preview without finishing the preview.
    ///
    /// The outer error is a lifecycle failure: the preview was replaced or
    /// cancelled, or the client shut down. The inner error is the public
    /// provider or parse failure, which the caller reports and finishes.
    /// `mc_block_seqno` pins the emulated state to that block.
    async fn evaluate_preview_boc(
        &self,
        generation: u64,
        config: &WalletClientConfig,
        expected_source: &TonAddressString,
        emulation_request_id: HttpRequestId,
        boc: &Boc,
        mc_block_seqno: Option<u32>,
    ) -> Result<Result<EvaluatedEmulation, WalletClientError>, WalletClientError> {
        let emulation_request =
            match build_emulation_request(config, emulation_request_id, boc, mc_block_seqno) {
                Ok(request) => request,
                Err(error) => {
                    return Ok(Err(WalletClientError::SendPreviewFailed {
                        diagnostic: bounded_diagnostic(error.to_string()),
                    }));
                }
            };

        Ok(self
            .execute_tracked_preview_request(generation, &emulation_request)
            .await?
            .and_then(|body| parse_emulation(&body, expected_source))
            .map_err(|error| {
                let not_accepted = is_message_not_accepted(&error);
                let diagnostic = bounded_diagnostic(error.developer_message);
                if not_accepted {
                    WalletClientError::EmulationMessageNotAccepted { diagnostic }
                } else {
                    WalletClientError::EmulationFailed { diagnostic }
                }
            }))
    }

    /// Emulates the exact operation of a preview that asked for its fee.
    ///
    /// A created operation is the default preview, and it is a quote only
    /// with the spend its answer establishes for `messages`. When the wallet
    /// skipped every message, `companion` is emulated in the same preview,
    /// pinned to the operation's block, to establish the operation's fee and
    /// spend. The outer error is a lifecycle failure; the inner one is the
    /// emulation error of the operation itself.
    async fn quote_operation(
        &self,
        generation: u64,
        config: &WalletClientConfig,
        emulation_request_id: HttpRequestId,
        boc: &Boc,
        messages: &[SendMessage],
        companion: impl FnOnce() -> Option<Boc>,
    ) -> Result<Result<OperationQuote, WalletClientError>, WalletClientError> {
        let evaluated = match self
            .evaluate_preview_boc(
                generation,
                config,
                &config.address,
                emulation_request_id,
                boc,
                None,
            )
            .await?
        {
            Ok(evaluated) => evaluated,
            Err(error) => return Ok(Err(error)),
        };
        if !evaluated.wallet_succeeded {
            return Ok(Err(rejected_emulation(
                &evaluated,
                "emulated transfer did not complete successfully",
            )));
        }

        let raw_fee = evaluated.summary.wallet_fees_nanograms.clone();
        let unusable = |operation_fee, operation_spend, error| {
            Ok(Ok(OperationQuote::Unusable(UnusableQuote {
                raw_fee: raw_fee.clone(),
                operation_fee,
                operation_spend,
                error,
            })))
        };
        match evaluated.delivery {
            Some(delivery) if delivery.created_all(messages.len()) => {
                if raw_fee.as_biguint() == &BigUint::default() {
                    return unusable(
                        None,
                        None,
                        WalletClientError::EmulationFailed {
                            diagnostic: "emulated wallet fee is zero".to_owned(),
                        },
                    );
                }
                match operation_spend(&raw_fee, &evaluated, messages) {
                    Some(spend) => Ok(Ok(OperationQuote::Created {
                        emulation: evaluated.summary,
                        spend,
                    })),
                    // The created operation's fee stands; without its spend
                    // the preview is no quote.
                    None => unusable(
                        Some(raw_fee.clone()),
                        None,
                        WalletClientError::EmulationFailed {
                            diagnostic: SPEND_UNPROVED.to_owned(),
                        },
                    ),
                }
            }
            Some(delivery) if delivery.skipped_all(messages.len()) => {
                let (operation_fee, operation_spend) = match companion() {
                    Some(companion) => self
                        .quote_companion(generation, config, &evaluated, messages, &companion)
                        .await?
                        .map_or((None, None), |(fee, spend)| (Some(fee), spend)),
                    None => (None, None),
                };
                unusable(
                    operation_fee,
                    operation_spend,
                    rejected_emulation(&evaluated, CREATED_NONE),
                )
            }
            Some(_) => unusable(
                None,
                None,
                rejected_emulation(&evaluated, CREATED_ONLY_SOME),
            ),
            None => unusable(
                None,
                None,
                WalletClientError::EmulationFailed {
                    diagnostic: DELIVERY_UNREPORTED.to_owned(),
                },
            ),
        }
    }

    /// Emulates the zero-value companion at the operation's block and returns
    /// the operation's fee when the two answers establish it, with the
    /// operation's spend on `messages` when the companion's forwarding fees
    /// establish that too.
    ///
    /// The companion request belongs to the same preview, so cancelling the
    /// preview cancels it too. Only lifecycle failures are errors; any other
    /// failure leaves the fee and the spend unknown.
    async fn quote_companion(
        &self,
        generation: u64,
        config: &WalletClientConfig,
        operation: &EvaluatedEmulation,
        messages: &[SendMessage],
        companion: &Boc,
    ) -> Result<Option<(UnsignedDecimalString, Option<UnsignedDecimalString>)>, WalletClientError>
    {
        if operation.composition.is_none() {
            return Ok(None);
        }
        let Ok(request_id) = self.allocate_preview_request_id(generation)? else {
            return Ok(None);
        };
        let evaluated = self
            .evaluate_preview_boc(
                generation,
                config,
                &config.address,
                request_id,
                companion,
                Some(operation.summary.mc_block_seqno),
            )
            .await?;
        Ok(evaluated.ok().and_then(|companion| {
            // The companion created the same messages outside their roots, so
            // its forwarding fees are the operation's own (see
            // `shortfall_companion`); the modes stay the operation's.
            let fee = composite_fee(operation, &companion, messages.len())?;
            let spend = operation_spend(&fee, &companion, messages);
            Some((fee, spend))
        }))
    }

    /// Allocates the identifier of a further request of the current preview.
    ///
    /// The outer error is a lifecycle failure; an exhausted identifier space
    /// is returned inside.
    fn allocate_preview_request_id(
        &self,
        generation: u64,
    ) -> Result<Result<HttpRequestId, WalletClientError>, WalletClientError> {
        let mut state = self.lock()?;
        ensure_running(&state)?;
        if !state.is_current(OperationFamily::Preview, generation) {
            return Err(WalletClientError::StateUnavailable);
        }
        Ok(state.allocate_request_id())
    }

    fn preview_error(&self, generation: u64, error: WalletClientError) -> WalletClientError {
        match self.finish_preview(generation) {
            Ok(()) => error,
            Err(state_error) => state_error,
        }
    }

    fn finish_preview(&self, generation: u64) -> Result<(), WalletClientError> {
        let mut state = self.lock()?;
        if state.is_current(OperationFamily::Preview, generation) {
            state.active_preview = None;
            Ok(())
        } else if state.shutdown {
            Err(WalletClientError::Shutdown)
        } else {
            Err(WalletClientError::StateUnavailable)
        }
    }

    fn start_preview_request(
        &self,
        generation: u64,
        request_id: HttpRequestId,
    ) -> Result<(), WalletClientError> {
        let mut state = self.lock()?;
        ensure_running(&state)?;
        let Some((active_generation, request_ids)) = state.active_preview.as_mut() else {
            return Err(WalletClientError::StateUnavailable);
        };
        if *active_generation != generation {
            return Err(WalletClientError::StateUnavailable);
        }
        request_ids.push(request_id);
        Ok(())
    }

    /// Executes a preview-owned provider request and returns its checked body.
    ///
    /// Tracking is finished after the transport completes and before its result
    /// is propagated, including for rejected responses.
    async fn execute_tracked_preview_request(
        &self,
        generation: u64,
        request: &HttpRequest,
    ) -> Result<Result<Vec<u8>, DomainError>, WalletClientError> {
        self.start_preview_request(generation, request.id)?;
        let result = self.transport.execute(request).await;
        self.finish_preview_request(generation, request.id)?;
        Ok(result)
    }

    fn finish_preview_request(
        &self,
        generation: u64,
        request_id: HttpRequestId,
    ) -> Result<(), WalletClientError> {
        let mut state = self.lock()?;
        ensure_running(&state)?;
        let Some((active_generation, request_ids)) = state.active_preview.as_mut() else {
            return Err(WalletClientError::StateUnavailable);
        };
        if *active_generation != generation {
            return Err(WalletClientError::StateUnavailable);
        }
        request_ids.retain(|active| *active != request_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use futures::executor::block_on;
    use ton::block_tlb::{CommonMsgInfo, Msg};
    use ton::ton_core::cell::TonCell;
    use ton::ton_core::traits::tlb::TLB;
    use ton::ton_core::types::tlb_core::TLBCoins;
    use ton::ton_wallet::WalletExtMsgBody;

    use super::*;
    use crate::domain::ProtectedSecretRead;
    use crate::wallet::crypto::{derive_wallet, derive_wallet_public_state};
    use crate::{
        HttpHostError, HttpHostErrorKind, HttpMethod, HttpResponse, JournalCompareExchange,
        JournalCompareExchangeResult, JournalHostError, JournalKey, JournalRecord, Network,
        NonEmptyString, ProtectedSecretHostError, ProtectedSecretRef, ProtectedSecretStore,
        ProviderConfig, SendExpiration, SendMessageBody, WalletHttpHost, WalletPlatformHost,
    };

    /// A throwaway phrase; previews never read it.
    const MNEMONIC: &str =
        "notice tortoise soup strong gun divide offer process salon siren general carry";
    const DESTINATION: &str = "0:2222222222222222222222222222222222222222222222222222222222222222";
    const DESTINATION_B: &str =
        "0:3333333333333333333333333333333333333333333333333333333333333333";
    /// The comment of the commented shapes.
    const COMMENT: &str = "shortfall fee probe";
    /// The provider time of every scripted account read.
    const PROVIDER_TIME: u64 = 1;

    /// A provider account state answered by [`ScriptedHost`].
    #[derive(Clone, Copy)]
    struct Account {
        balance: u64,
        status: AccountStatus,
        /// The `seqno` get-method answer, read only for an active account.
        seqno: u32,
    }

    /// The public rev00 wallet `0:C48024FF…9339` as read on mainnet.
    const W4: Account = Account {
        balance: 701_082_553,
        status: AccountStatus::Active,
        seqno: 4,
    };
    /// The public rev00 wallet `0:BCF53F47…8F48`, with a 5-byte balance.
    const W5: Account = Account {
        balance: 100_006_637_868,
        status: AccountStatus::Active,
        seqno: 96,
    };
    /// A never-funded throwaway rev00 wallet: no state on chain.
    const NEVER_DEPLOYED: Account = Account {
        balance: 0,
        status: AccountStatus::Uninitialized,
        seqno: 0,
    };
    /// The public deployed rev00 wallet `0:94A0AC8B…9785` with a zero balance.
    const DEPLOYED_ZERO: Account = Account {
        balance: 0,
        status: AccountStatus::Active,
        seqno: 1,
    };
    /// The public v3r1 wallet `0:386E0E9B…2899`, whose balance is below the
    /// flat gas price of 6667.
    const DUST: Account = Account {
        balance: 4_379,
        status: AccountStatus::Active,
        seqno: 3,
    };

    /// The root wallet transaction fields of one emulateTrace answer that the
    /// engine reads; [`answer`] builds the rest of the answer around them.
    ///
    /// Unless a constant says otherwise, these copy the fields of mainnet
    /// answers for the wallets above (fake signature, `ignore_chksig`), with
    /// the account rewritten to the test wallet: faithful fixtures, not a chain
    /// proof for the test wallet. Every one of them ran the wallet code with
    /// compute exit 0 and action result 0.
    #[derive(Clone, Copy)]
    struct Root {
        block: u32,
        total_fees: u64,
        storage_fees: u64,
        gas_used: u64,
        /// `tot_actions`, `skipped_actions`, `msgs_created`.
        delivery: (u16, u16, u16),
        /// `total_action_fees`, left out of the answer when zero, as the
        /// protocol does.
        action_fees: u64,
        /// `total_fwd_fees`, left out of the answer when zero (`null` in
        /// every captured skipped answer), as the protocol does.
        forwarding: u64,
    }

    impl Root {
        /// This root's fee composite with `companion`: the operation's fee.
        const fn composite(self, companion: Self) -> u64 {
            self.total_fees - self.action_fees + companion.action_fees
        }
    }

    /// The wallet's spend beyond `value` that a captured created answer
    /// shows: its root transaction's `account_state_before.balance` minus
    /// its `account_state_after.balance`, minus the value. An oracle
    /// independent of the engine's fee fields.
    const fn debit_spend(value: u64, before: u64, after: u64) -> u64 {
        before - after - value
    }

    const SKIPPED: (u16, u16, u16) = (1, 1, 0);
    const CREATED: (u16, u16, u16) = (1, 0, 1);

    /// `W4` at block 104746942: 1e9 (4 bytes), empty body, modes 3, 2 and 18.
    const W4_SKIPPED_EMPTY: Root = w4(396_627, SKIPPED, 1_666, 0);
    /// `W4` at block 104746942: 5e9 (5 bytes), empty body, modes 3 and 2.
    const W4_SKIPPED_EMPTY_5B: Root = w4(397_160, SKIPPED, 1_666, 0);
    /// `W4` at block 104746942: 1e9, comment, mode 3.
    const W4_SKIPPED_COMMENT: Root = w4(408_894, SKIPPED, 1_666, 0);
    /// `W4` at block 104746942: 1e9, opcode, query id and a referenced text, mode 3.
    const W4_SKIPPED_PAYLOAD: Root = w4(421_493, SKIPPED, 3_332, 0);
    /// `W4` at block 104746942: 1e9, `StateInit` and comment, modes 3 and 2.
    const W4_SKIPPED_INIT: Root = w4(460_626, SKIPPED, 4_998, 0);
    /// `W4` at block 104746942: value 0, empty body, modes 3 and 19.
    const W4_ZERO_EMPTY: Root = w4(417_272, CREATED, 24_444, 73_334);
    /// `W4` at block 104746942: value 0, empty body, modes 2 and 18, which
    /// take the forwarding fee from the zero value and skip.
    const W4_ZERO_EMPTY_KEPT_MODE: Root = w4(392_828, SKIPPED, 0, 0);
    /// `W4` at block 104746942: value 0, comment, mode 3.
    const W4_ZERO_COMMENT: Root = w4(433_627, CREATED, 28_533, 85_601);
    /// `W4` at block 104746942: value 0, the payload above, mode 3.
    const W4_ZERO_PAYLOAD: Root = w4(448_205, CREATED, 32_177, 96_534);
    /// `W4` at block 104746942: value 0, `StateInit` and comment, mode 3.
    const W4_ZERO_INIT: Root = w4(498_026, CREATED, 44_532, 133_601);
    /// `W4` at block 104746942: 1e8 (4 bytes), empty body, modes 3, 2, 18 and 19.
    const W4_CREATED_EMPTY: Root = w4(419_405, CREATED, 24_444, 73_334);
    /// `W4` at block 104746942: 1e7 (3 bytes), empty body, mode 3.
    const W4_CREATED_EMPTY_3B: Root = w4(418_872, CREATED, 24_444, 73_334);
    /// `W4` at block 104746942: 1e8, comment, mode 3.
    const W4_CREATED_COMMENT: Root = w4(435_761, CREATED, 28_533, 85_601);
    /// `W4` at block 104746942: 1e8, the payload above, mode 3.
    const W4_CREATED_PAYLOAD: Root = w4(450_338, CREATED, 32_177, 96_534);
    /// `W4` at block 104746942: 1e8, `StateInit` and comment, modes 3 and 2.
    const W4_CREATED_INIT: Root = w4(500_160, CREATED, 44_532, 133_601);

    /// `W5` at block 104747074: 5e11 (5 bytes), empty body, mode 3.
    const W5_SKIPPED_EMPTY_5B: Root = w5(397_140, SKIPPED, 1_666, 0);
    /// `W5` at block 104747074: 2e12 (6 bytes), empty body, mode 3.
    const W5_SKIPPED_EMPTY_6B: Root = w5(397_674, SKIPPED, 1_666, 0);
    /// `W5` at block 104747074: 5e11, comment, mode 18.
    const W5_SKIPPED_COMMENT: Root = w5(409_407, SKIPPED, 1_666, 0);
    /// `W5` at block 104747074: 5e11, `StateInit` and comment, mode 2.
    const W5_SKIPPED_INIT: Root = w5(461_139, SKIPPED, 4_998, 0);
    /// `W5` at block 104747074: value 0, empty body, mode 3.
    const W5_ZERO_EMPTY: Root = w5(417_252, CREATED, 24_444, 73_334);
    /// `W5` at block 104747074: value 0, comment, mode 19.
    const W5_ZERO_COMMENT: Root = w5(433_607, CREATED, 28_533, 85_601);
    /// `W5` at block 104747074: value 0, `StateInit` and comment, mode 3.
    const W5_ZERO_INIT: Root = w5(498_006, CREATED, 44_532, 133_601);
    /// `W5` at block 104747074: 5e9 (5 bytes), empty body, mode 3.
    const W5_CREATED_EMPTY_5B: Root = w5(419_918, CREATED, 24_444, 73_334);
    /// `W5` at block 104747074: 5e9, comment, mode 18.
    const W5_CREATED_COMMENT: Root = w5(436_274, CREATED, 28_533, 85_601);
    /// `W5` at block 104747074: 5e9, `StateInit` and comment, mode 2.
    const W5_CREATED_INIT: Root = w5(500_673, CREATED, 44_532, 133_601);

    /// `W4` at the earlier block 104737326, empty body, mode 3: every value
    /// from 700614284 through 700685951 and 1e9, all of 4 bytes.
    const W4_EARLIER_SKIPPED: Root = w4_earlier(396_602, SKIPPED, 1_666, 0);
    /// `W4` at block 104737326: value 0, empty body, mode 3.
    const W4_EARLIER_ZERO: Root = w4_earlier(417_247, CREATED, 24_444, 73_334);
    /// `W4` at block 104737326: 1e8, 5e8, 7e8 and 700614283, the largest
    /// value whose message the wallet still created.
    const W4_EARLIER_CREATED: Root = w4_earlier(419_380, CREATED, 24_444, 73_334);

    const fn w4(
        total_fees: u64,
        delivery: (u16, u16, u16),
        action_fees: u64,
        forwarding: u64,
    ) -> Root {
        Root {
            block: 104_746_942,
            total_fees,
            storage_fees: 26,
            gas_used: 3_560,
            delivery,
            action_fees,
            forwarding,
        }
    }

    const fn w5(
        total_fees: u64,
        delivery: (u16, u16, u16),
        action_fees: u64,
        forwarding: u64,
    ) -> Root {
        Root {
            block: 104_747_074,
            total_fees,
            storage_fees: 6,
            gas_used: 3_560,
            delivery,
            action_fees,
            forwarding,
        }
    }

    const fn w4_earlier(
        total_fees: u64,
        delivery: (u16, u16, u16),
        action_fees: u64,
        forwarding: u64,
    ) -> Root {
        Root {
            block: 104_737_326,
            total_fees,
            storage_fees: 1,
            gas_used: 3_560,
            delivery,
            action_fees,
            forwarding,
        }
    }

    /// One scripted answer to an emulateTrace request.
    enum Reply {
        /// An HTTP status and a JSON body.
        Json(u16, serde_json::Value),
        /// An HTTP 200 body that is not JSON.
        Malformed,
        /// A host transport failure.
        Offline,
        /// Waits until the test releases the request, then answers like the
        /// inner reply.
        Held(Box<Reply>),
    }

    /// The complete answer for `root`, in the shape Toncenter returns.
    fn answer_json(address: &str, root: Root) -> serde_json::Value {
        let (total_actions, skipped_actions, messages_created) = root.delivery;
        let mut action = serde_json::json!({
            "success": true,
            "valid": true,
            "no_funds": false,
            "result_code": 0,
            "tot_actions": total_actions,
            "spec_actions": 0,
            "skipped_actions": skipped_actions,
            "msgs_created": messages_created,
        });
        if root.action_fees != 0 {
            action["total_action_fees"] = root.action_fees.to_string().into();
        }
        if root.forwarding != 0 {
            action["total_fwd_fees"] = root.forwarding.to_string().into();
        }
        // One entry per created message, as in every captured answer, and an
        // empty list for a skipped one; the engine reads only its length.
        let out_msgs = (0..messages_created)
            .map(|_| serde_json::json!({ "source": address, "destination": DESTINATION }))
            .collect::<Vec<_>>();
        serde_json::json!({
            "mc_block_seqno": root.block,
            "trace": { "tx_hash": "root" },
            "transactions": {
                "root": {
                    "account": address,
                    "total_fees": root.total_fees.to_string(),
                    "out_msgs": out_msgs,
                    "description": {
                        "type": "ord",
                        "aborted": false,
                        "storage_ph": {
                            "storage_fees_collected": root.storage_fees.to_string(),
                            "status_change": "unchanged"
                        },
                        "compute_ph": {
                            "skipped": false,
                            "success": true,
                            "exit_code": 0,
                            "gas_used": root.gas_used.to_string()
                        },
                        "action": action,
                    }
                }
            },
            "is_incomplete": false,
        })
    }

    fn answer(address: &str, root: Root) -> Reply {
        Reply::Json(200, answer_json(address, root))
    }

    /// The answer for `root` with its root transaction changed by `edit`.
    fn edited(address: &str, root: Root, edit: fn(&mut serde_json::Value)) -> Reply {
        let mut body = answer_json(address, root);
        edit(&mut body["transactions"]["root"]);
        Reply::Json(200, body)
    }

    /// The HTTP 500 answer Toncenter gives when the account rejects the
    /// external message before its code runs, as captured for the
    /// never-deployed, the deployed zero and the dust wallets.
    fn rejection(address: &str) -> Reply {
        let account = address.split_once(':').map_or(address, |(_, hash)| hash);
        Reply::Json(
            500,
            serde_json::json!({
                "error": format!(
                    "failed to emulate shard block: cannot run message on account inbound \
                     external message rejected by account {account} before smart-contract \
                     execution"
                )
            }),
        )
    }

    /// A provider call that a preview makes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Call {
        /// `getAddressInformation` for the configured wallet.
        Account,
        /// The JSON-RPC `runGetMethod` read of the configured wallet's `seqno`.
        Seqno,
        /// `emulateTrace` with the `mc_block_seqno` of its body, `None` for `null`.
        Emulate(Option<u64>),
        /// Any other request, which the host fails (`sendBoc` included).
        Unexpected(String),
    }

    const UNTIL_OPERATION: [Call; 3] = [Call::Account, Call::Seqno, Call::Emulate(None)];

    /// Account, seqno, the unpinned operation and the companion pinned to `block`.
    fn with_companion(block: u32) -> Vec<Call> {
        vec![
            Call::Account,
            Call::Seqno,
            Call::Emulate(None),
            Call::Emulate(Some(block.into())),
        ]
    }

    /// Answers the configured wallet's account read and `seqno` read from an
    /// [`Account`] and each emulateTrace from the next scripted [`Reply`].
    /// Every request is recorded; any other request fails.
    struct ScriptedHost {
        address: String,
        account: Account,
        emulations: Mutex<VecDeque<Reply>>,
        requests: Mutex<Vec<HttpRequest>>,
        cancelled: Mutex<Vec<HttpRequestId>>,
        hold: Mutex<Option<(mpsc::Sender<HttpRequestId>, mpsc::Receiver<()>)>>,
    }

    impl ScriptedHost {
        fn requests(&self) -> Vec<HttpRequest> {
            self.requests.lock().expect("request lock").clone()
        }

        fn calls(&self) -> Vec<Call> {
            self.requests()
                .iter()
                .map(|request| self.classify(request))
                .collect()
        }

        /// The JSON bodies of the recorded emulateTrace requests, in order.
        fn emulations(&self) -> Vec<serde_json::Value> {
            self.requests()
                .iter()
                .filter(|request| matches!(self.classify(request), Call::Emulate(_)))
                .map(|request| serde_json::from_slice(&request.body).expect("emulation body"))
                .collect()
        }

        fn cancelled(&self) -> Vec<HttpRequestId> {
            self.cancelled.lock().expect("cancel lock").clone()
        }

        fn classify(&self, request: &HttpRequest) -> Call {
            let unexpected = || Call::Unexpected(request.url.clone());
            let Ok(url) = url::Url::parse(&request.url) else {
                return unexpected();
            };
            if url.host_str() != Some("provider.example") {
                return unexpected();
            }
            let body = || serde_json::from_slice::<serde_json::Value>(&request.body).ok();
            match (request.method, url.path()) {
                (HttpMethod::Get, "/api/v2/getAddressInformation") => {
                    let query = url.query_pairs().into_owned().collect::<Vec<_>>();
                    if query == [("address".to_owned(), self.address.clone())] {
                        Call::Account
                    } else {
                        unexpected()
                    }
                }
                (HttpMethod::Post, "/api/v2/jsonRPC") => {
                    if let Some(body) = body()
                        && body["method"] == "runGetMethod"
                        && body["params"]["method"] == "seqno"
                        && body["params"]["address"] == self.address.as_str()
                    {
                        Call::Seqno
                    } else {
                        unexpected()
                    }
                }
                (HttpMethod::Post, "/api/emulate/v1/emulateTrace") => {
                    let Some(body) = body() else {
                        return unexpected();
                    };
                    let block = &body["mc_block_seqno"];
                    if block.is_null() {
                        Call::Emulate(None)
                    } else {
                        block
                            .as_u64()
                            .map_or_else(unexpected, |block| Call::Emulate(Some(block)))
                    }
                }
                _ => unexpected(),
            }
        }

        fn respond(
            &self,
            request: &HttpRequest,
            reply: Reply,
        ) -> Result<HttpResponse, HttpHostError> {
            let (status, body) = match reply {
                Reply::Json(status, body) => {
                    (status, serde_json::to_vec(&body).expect("response JSON"))
                }
                Reply::Malformed => (200, b"{\"mc_block_seqno\": 104746942, \"trace\"".to_vec()),
                Reply::Offline => {
                    return Err(HttpHostError::Failed {
                        kind: HttpHostErrorKind::Offline,
                        diagnostic: "scripted offline".to_owned(),
                    });
                }
                Reply::Held(reply) => {
                    let (held, release) = self
                        .hold
                        .lock()
                        .expect("hold lock")
                        .take()
                        .expect("the test armed a hold");
                    held.send(request.id).expect("the test waits for the hold");
                    release
                        .recv_timeout(Duration::from_secs(60))
                        .expect("the test releases the hold");
                    return self.respond(request, *reply);
                }
            };
            Ok(HttpResponse {
                status,
                headers: Vec::new(),
                body,
                final_url: request.url.clone(),
            })
        }
    }

    #[async_trait::async_trait]
    impl WalletHttpHost for ScriptedHost {
        async fn execute_http(&self, request: HttpRequest) -> Result<HttpResponse, HttpHostError> {
            self.requests
                .lock()
                .expect("request lock")
                .push(request.clone());
            let reply = match self.classify(&request) {
                Call::Account => Reply::Json(
                    200,
                    serde_json::json!({
                        "ok": true,
                        "result": {
                            "balance": self.account.balance.to_string(),
                            "state": state_name(self.account.status),
                            "sync_utime": PROVIDER_TIME
                        }
                    }),
                ),
                Call::Seqno => Reply::Json(
                    200,
                    serde_json::json!({
                        "ok": true,
                        "result": {
                            "exit_code": 0,
                            "stack": [["num", format!("{:#x}", self.account.seqno)]]
                        }
                    }),
                ),
                Call::Emulate(_) => self
                    .emulations
                    .lock()
                    .expect("emulation lock")
                    .pop_front()
                    .expect("a scripted emulation answer"),
                Call::Unexpected(_) => {
                    return Err(HttpHostError::Failed {
                        kind: HttpHostErrorKind::Other,
                        diagnostic: "unexpected scripted request".to_owned(),
                    });
                }
            };
            self.respond(&request, reply)
        }

        async fn cancel_http(&self, request_id: HttpRequestId) {
            self.cancelled.lock().expect("cancel lock").push(request_id);
        }
    }

    /// The Toncenter `state` string for `status`.
    const fn state_name(status: AccountStatus) -> &'static str {
        match status {
            AccountStatus::Nonexistent => "nonexistent",
            AccountStatus::Uninitialized => "uninitialized",
            AccountStatus::Active => "active",
            AccountStatus::Frozen => "frozen",
            AccountStatus::Unknown => "unknown",
        }
    }

    /// A preview reads no protected secret and no journal.
    struct NoSecretHost;

    #[async_trait::async_trait]
    impl WalletPlatformHost for NoSecretHost {
        async fn read_protected_secret(
            &self,
            _request: ProtectedSecretRead,
        ) -> Result<Vec<u8>, ProtectedSecretHostError> {
            panic!("a preview must not read the protected secret")
        }

        async fn store_protected_secret(
            &self,
            _request: ProtectedSecretStore,
        ) -> Result<(), ProtectedSecretHostError> {
            panic!("a preview must not store a secret")
        }

        async fn delete_protected_secret(
            &self,
            _secret_ref: ProtectedSecretRef,
        ) -> Result<(), ProtectedSecretHostError> {
            panic!("a preview must not delete a secret")
        }

        async fn load_journal(
            &self,
            _key: JournalKey,
        ) -> Result<Option<JournalRecord>, JournalHostError> {
            panic!("a preview must not read the journal")
        }

        async fn compare_exchange_journal(
            &self,
            _mutation: JournalCompareExchange,
        ) -> Result<JournalCompareExchangeResult, JournalHostError> {
            panic!("a preview must not write the journal")
        }
    }

    fn client_config() -> WalletClientConfig {
        let wallet = derive_wallet(MNEMONIC, Network::Testnet).expect("wallet derives");
        WalletClientConfig {
            record_id: NonEmptyString::try_from("shortfall-preview-test").expect("record ID"),
            address: TonAddressString::from_address(&wallet.address, Network::Testnet),
            public_key: wallet.key_pair.public_key.to_vec(),
            local_secret_ref: None,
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

    /// A client over a fresh [`ScriptedHost`] and the panicking [`NoSecretHost`].
    struct Scripted {
        client: Arc<WalletClient>,
        http: Arc<ScriptedHost>,
    }

    impl Scripted {
        /// `emulations` receives the test wallet's raw address for the answers.
        fn new(account: Account, emulations: impl FnOnce(&str) -> Vec<Reply>) -> Self {
            let config = client_config();
            let raw = config.address.as_address().to_hex().to_uppercase();
            let http = Arc::new(ScriptedHost {
                address: config.address.as_str().to_owned(),
                account,
                emulations: Mutex::new(emulations(&raw).into()),
                requests: Mutex::new(Vec::new()),
                cancelled: Mutex::new(Vec::new()),
                hold: Mutex::new(None),
            });
            let client = WalletClient::new(config, http.clone(), Arc::new(NoSecretHost))
                .expect("client builds");
            Self { client, http }
        }

        fn preview(&self, request: SendPreviewRequest) -> Result<SendPreview, WalletClientError> {
            let result = block_on(self.client.preview_send(request));
            assert!(
                self.client.lock().expect("state").active_preview.is_none(),
                "the preview slot is finished"
            );
            result
        }

        fn unused_answers(&self) -> usize {
            self.http.emulations.lock().expect("emulation lock").len()
        }
    }

    /// Runs one preview against scripted answers and returns its result and
    /// provider calls; every scripted answer must be used.
    fn run(
        account: Account,
        request: SendPreviewRequest,
        emulations: impl FnOnce(&str) -> Vec<Reply>,
    ) -> (Result<SendPreview, WalletClientError>, Scripted) {
        let scripted = Scripted::new(account, emulations);
        let result = scripted.preview(request);
        assert_eq!(
            scripted.unused_answers(),
            0,
            "every scripted answer is used"
        );
        assert!(
            scripted
                .http
                .calls()
                .iter()
                .all(|call| !matches!(call, Call::Unexpected(_))),
            "{:?}",
            scripted.http.calls()
        );
        (result, scripted)
    }

    /// The message shapes of the captured answers.
    #[derive(Clone, Copy, Debug)]
    enum Shape {
        Empty,
        Comment,
        /// A 32-bit opcode, a 64-bit query id and a referenced text cell.
        Payload,
        /// A destination `StateInit` with a comment.
        StateInit,
    }

    fn payload() -> Boc {
        let mut text = TonCell::builder();
        text.write_bits(COMMENT.as_bytes(), COMMENT.len() * 8)
            .expect("text");
        let text = text.build().expect("text cell");
        let mut body = TonCell::builder();
        body.write_bits([0x12_u8, 0x34, 0x56, 0x78], 32)
            .expect("opcode");
        body.write_bits([0_u8, 0, 0, 0, 0, 0, 0, 7], 64)
            .expect("query id");
        body.write_ref(text).expect("text reference");
        let body = body.build().expect("payload cell");
        Boc::try_from(body.to_boc().expect("payload BOC")).expect("payload")
    }

    fn state_init() -> Boc {
        let (_, state_init) =
            derive_wallet_public_state(&[7; 32], Network::Testnet).expect("state init derives");
        Boc::try_from(state_init.to_boc().expect("state init BOC")).expect("state init")
    }

    fn message(nanograms: u64, send_mode: Option<i32>, shape: Shape) -> SendMessage {
        SendMessage {
            destination: TonAddressString::try_from(DESTINATION).expect("destination"),
            amount: SendAmount::exact(nanograms.to_string()).expect("amount"),
            body: match shape {
                Shape::Empty => SendMessageBody::Empty,
                Shape::Comment | Shape::StateInit => SendMessageBody::Comment {
                    text: COMMENT.to_owned(),
                },
                Shape::Payload => SendMessageBody::RawPayload { boc: payload() },
            },
            bounce: false,
            state_init: matches!(shape, Shape::StateInit).then(state_init),
            send_mode,
        }
    }

    fn request(messages: Vec<SendMessage>, estimate_shortfall: bool) -> SendPreviewRequest {
        SendPreviewRequest {
            intent: SendIntent {
                expiration: SendExpiration::EngineDefault,
                messages,
            },
            estimate_shortfall,
        }
    }

    fn single(
        nanograms: u64,
        send_mode: Option<i32>,
        shape: Shape,
        estimate_shortfall: bool,
    ) -> SendPreviewRequest {
        request(
            vec![message(nanograms, send_mode, shape)],
            estimate_shortfall,
        )
    }

    /// The fake-signed external message that the default builder makes for
    /// `request` from `account` at the scripted provider time.
    fn expected_boc(request: &SendPreviewRequest, account: Account) -> Boc {
        let config = client_config();
        let fresh = FreshSendAccount {
            status: account.status,
            seqno: if matches!(account.status, AccountStatus::Active) {
                account.seqno
            } else {
                0
            },
        };
        let valid_until = resolve_send_expiration(
            &request.intent.expiration,
            PROVIDER_TIME,
            config.send_validity_seconds,
        )
        .expect("expiration resolves");
        prepare_transfer_emulation(
            &config.address,
            &config.public_key,
            config.network,
            request,
            &fresh,
            valid_until,
        )
        .expect("message builds")
    }

    /// One recorded emulation, decoded with the TON readers.
    struct Decoded {
        boc: Boc,
        external: Msg<TonCell>,
        wallet: WalletExtMsgBody,
        messages: Vec<Msg<TonCell>>,
    }

    fn decode(body: &serde_json::Value) -> Decoded {
        let boc = Boc::try_from(body["boc"].as_str().expect("BOC string")).expect("BOC");
        let root = TonCell::from_boc(boc.as_bytes().to_vec()).expect("BOC parses");
        let external = Msg::<TonCell>::from_cell(&root).expect("external message parses");
        let (wallet, _signature) =
            WalletExtMsgBody::read_signed(&mut external.body.value.parser()).expect("request");
        let messages = wallet
            .msgs
            .iter()
            .map(|cell| Msg::<TonCell>::from_cell(cell).expect("internal message parses"))
            .collect();
        Decoded {
            boc,
            external,
            wallet,
            messages,
        }
    }

    fn coins(message: &Msg<TonCell>) -> TLBCoins {
        let CommonMsgInfo::Int(info) = &message.info else {
            panic!("wallet actions are internal messages");
        };
        info.value.coins
    }

    /// Asserts that `operation` is the default builder's message for
    /// `request` and that `companion` is the same external message with
    /// every value 0 and modes 2 and 18 raised to 3 and 19, and nothing else
    /// changed.
    fn assert_operation_and_companion(
        request: &SendPreviewRequest,
        account: Account,
        operation: &serde_json::Value,
        companion: &serde_json::Value,
    ) {
        let operation = decode(operation);
        let companion = decode(companion);
        let defaulted = SendPreviewRequest {
            estimate_shortfall: false,
            ..request.clone()
        };
        assert_eq!(operation.boc, expected_boc(&defaulted, account));
        for (message, sent) in request.intent.messages.iter().zip(&operation.messages) {
            let SendAmount::Exact { nanograms } = &message.amount else {
                panic!("a shortfall operation has exact values");
            };
            let nanograms = nanograms.try_to::<u128>().expect("value fits");
            assert_eq!(coins(sent), TLBCoins::new(nanograms));
        }

        assert_eq!(companion.external.info, operation.external.info);
        assert_eq!(companion.external.init, operation.external.init);
        assert_eq!(companion.wallet.wallet_id, operation.wallet.wallet_id);
        assert_eq!(companion.wallet.valid_until, operation.wallet.valid_until);
        assert_eq!(companion.wallet.msg_seqno, operation.wallet.msg_seqno);
        let raised: Vec<u8> = operation
            .wallet
            .msgs_modes
            .iter()
            .map(|mode| match mode {
                2 => 3,
                18 => 19,
                mode => *mode,
            })
            .collect();
        assert_eq!(companion.wallet.msgs_modes, raised);
        assert_eq!(companion.wallet.msgs.len(), operation.wallet.msgs.len());
        for (sent, cell) in operation.messages.iter().zip(&companion.wallet.msgs) {
            let mut zeroed = sent.clone();
            let CommonMsgInfo::Int(info) = &mut zeroed.info else {
                panic!("wallet actions are internal messages");
            };
            assert!(info.value.other.is_empty());
            info.value.coins = TLBCoins::ZERO;
            let zeroed = zeroed.to_cell().expect("message serializes");
            assert_eq!(
                zeroed.hash().expect("hash"),
                cell.hash().expect("hash"),
                "the companion message is the operation's with value 0"
            );
        }
    }

    fn decimal(value: u64) -> UnsignedDecimalString {
        UnsignedDecimalString::from(value)
    }

    fn short(
        account: Account,
        value: u64,
        fee: Option<u64>,
        spend: Option<u64>,
    ) -> WalletClientError {
        WalletClientError::InsufficientBalance {
            available_nanograms: decimal(account.balance),
            requested_nanograms: decimal(value),
            operation_fee_nanograms: fee.map(decimal),
            operation_spend_nanograms: spend.map(decimal),
        }
    }

    fn short_for_fees(
        account: Account,
        value: u64,
        estimated: u64,
        fee: Option<u64>,
        spend: Option<u64>,
    ) -> WalletClientError {
        WalletClientError::InsufficientBalanceForFees {
            available_nanograms: decimal(account.balance),
            requested_nanograms: decimal(value),
            estimated_fee_nanograms: decimal(estimated),
            operation_fee_nanograms: fee.map(decimal),
            operation_spend_nanograms: spend.map(decimal),
        }
    }

    /// The refusal of a value whose spend does not fit: above the balance
    /// the value refusal, otherwise the fee refusal, both with the
    /// operation's fee and spend.
    fn spend_refusal(account: Account, value: u64, fee: u64, spend: u64) -> WalletClientError {
        if value > account.balance {
            short(account, value, Some(fee), Some(spend))
        } else {
            short_for_fees(account, value, fee, Some(fee), Some(spend))
        }
    }

    const SPEND_UNPROVED: &str = "emulation did not establish the wallet's spend beyond the values";

    fn unproved_spend() -> WalletClientError {
        WalletClientError::EmulationFailed {
            diagnostic: SPEND_UNPROVED.to_owned(),
        }
    }

    fn rejected(diagnostic: &str) -> WalletClientError {
        WalletClientError::EmulationRejected {
            diagnostic: diagnostic.to_owned(),
            compute_exit_code: Some(0),
            action_result_code: Some(0),
        }
    }

    const NONE_CREATED: &str = "emulated wallet created none of the messages";
    const ONLY_SOME: &str = "emulated wallet created only some of the messages";

    fn unreported() -> WalletClientError {
        WalletClientError::EmulationFailed {
            diagnostic: "emulation did not report the wallet's message delivery".to_owned(),
        }
    }

    /// The successful preview of `request` from `account` for the answer of
    /// `root`, built from the fixture rather than by the engine's parser.
    fn expected_preview(request: &SendPreviewRequest, account: Account, root: Root) -> SendPreview {
        let config = client_config();
        let raw = config.address.as_address().to_hex().to_uppercase();
        SendPreview {
            messages: request.intent.messages.clone(),
            valid_until: resolve_send_expiration(
                &request.intent.expiration,
                PROVIDER_TIME,
                config.send_validity_seconds,
            )
            .expect("expiration resolves"),
            message_boc_base64: expected_boc(request, account),
            emulation: SendEmulation {
                mc_block_seqno: root.block,
                wallet_fees_nanograms: decimal(root.total_fees),
                trace_fees_nanograms: decimal(root.total_fees),
                transaction_count: 1,
                actions: Vec::new(),
                transactions: vec![crate::SendEmulationTransaction {
                    account: TonAddressString::try_from(raw).expect("raw address"),
                    succeeded: true,
                    is_root: true,
                }],
                trace_succeeded: true,
                is_incomplete: false,
            },
            operation_spend_nanograms: None,
        }
    }

    /// [`expected_preview`] of a preview that asked for the operation's fee,
    /// with the operation's `spend`.
    fn expected_quote(
        request: &SendPreviewRequest,
        account: Account,
        root: Root,
        spend: u64,
    ) -> SendPreview {
        let defaulted = SendPreviewRequest {
            estimate_shortfall: false,
            ..request.clone()
        };
        SendPreview {
            operation_spend_nanograms: Some(decimal(spend)),
            ..expected_preview(&defaulted, account, root)
        }
    }

    /// The complete requests of a default preview of `request` from an active
    /// `account` on a fresh client: the account, the seqno and one unpinned
    /// emulation of the default builder's message, with identifiers 1 to 3.
    fn expected_requests(request: &SendPreviewRequest, account: Account) -> Vec<HttpRequest> {
        let config = client_config();
        vec![
            build_toncenter_v2_request(
                &config,
                HttpRequestId { value: 1 },
                "getAddressInformation",
                &[("address", config.address.as_str())],
            )
            .expect("account request builds"),
            build_seqno_request(&config, HttpRequestId { value: 2 }).expect("seqno request builds"),
            build_emulation_request(
                &config,
                HttpRequestId { value: 3 },
                &expected_boc(request, account),
                None,
            )
            .expect("emulation request builds"),
        ]
    }

    /// Synthetic: a created two-message answer at `W4`'s block, the
    /// one-message capture plus a second empty message's action and
    /// forwarding fees; not chain data.
    const W4_CREATED_TWO: Root = Root {
        total_fees: 443_849,
        delivery: (2, 0, 2),
        action_fees: 48_888,
        forwarding: 146_668,
        ..W4_CREATED_EMPTY
    };

    /// A two-message intent for the synthetic two-message answers.
    fn batch() -> SendPreviewRequest {
        request(
            vec![
                message(100_000_000, Some(2), Shape::Empty),
                message(100_000_000, None, Shape::Comment),
            ],
            false,
        )
    }

    /// Without the flag a value above the balance still ends after the account read.
    #[test]
    fn default_preview_above_the_balance_reads_only_the_account() {
        let (result, scripted) = run(
            W4,
            single(1_000_000_000, Some(2), Shape::Empty, false),
            |_| Vec::new(),
        );
        assert_eq!(result, Err(short(W4, 1_000_000_000, None, None)));
        assert_eq!(scripted.http.calls(), [Call::Account]);
    }

    /// Above the balance the skipped operation is priced by a zero-value
    /// mode-3 companion pinned to the operation's block; the operation
    /// itself stays the exact requested message. Its mode-2 spend is the
    /// spend that the same block's created mode-2 answer debited.
    #[test]
    fn a_value_above_the_balance_carries_the_composite_fee() {
        let request = single(1_000_000_000, Some(2), Shape::Empty, true);
        let (result, scripted) = run(W4, request.clone(), |address| {
            vec![
                answer(address, W4_SKIPPED_EMPTY),
                answer(address, W4_ZERO_EMPTY),
            ]
        });
        let fee = W4_SKIPPED_EMPTY.composite(W4_ZERO_EMPTY);
        assert_eq!(fee, W4_CREATED_EMPTY.total_fees, "equals the direct quote");
        // Captured mode-2 1e8 answer: 701082553 before, 600687592 after.
        let spend = debit_spend(100_000_000, 701_082_553, 600_687_592);
        assert_eq!(spend, 394_961);
        assert_eq!(
            result,
            Err(short(W4, 1_000_000_000, Some(fee), Some(spend)))
        );
        assert_eq!(
            scripted.http.calls(),
            with_companion(W4_SKIPPED_EMPTY.block)
        );
        let ids: Vec<u64> = scripted
            .http
            .requests()
            .iter()
            .map(|request| request.id.value)
            .collect();
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]), "{ids:?}");

        let emulations = scripted.http.emulations();
        assert_operation_and_companion(&request, W4, &emulations[0], &emulations[1]);
        assert_eq!(decode(&emulations[0]).wallet.msgs_modes, [2]);
        assert_eq!(decode(&emulations[1]).wallet.msgs_modes, [3]);
        assert_eq!(decode(&emulations[1]).wallet.msg_seqno, W4.seqno);
    }

    /// Each send mode the served path accepts and each captured message
    /// shape gets the composite of its own captured answers, which equals
    /// the direct quote of an affordable message of the same shape and value
    /// length at the same block, and the spend that this direct answer
    /// debited from the wallet: the forwarding remainder added under +1, the
    /// action fee left out without it.
    #[test]
    fn every_supported_mode_and_shape_gets_its_exact_composite_fee() {
        // Wallet, mode, shape, operation, companion and direct quote, with
        // the direct answer's value and captured balances before and after.
        // Mode 19 itself was not emulated above the balance; its row reuses
        // the skipped answer captured identically for modes 3, 2 and 18.
        let rows = [
            (
                W4,
                None,
                Shape::Empty,
                W4_SKIPPED_EMPTY,
                W4_ZERO_EMPTY,
                W4_CREATED_EMPTY,
                (100_000_000, 701_082_553, 600_614_258),
            ),
            (
                W4,
                Some(3),
                Shape::Empty,
                W4_SKIPPED_EMPTY,
                W4_ZERO_EMPTY,
                W4_CREATED_EMPTY,
                (100_000_000, 701_082_553, 600_614_258),
            ),
            (
                W4,
                Some(2),
                Shape::Empty,
                W4_SKIPPED_EMPTY,
                W4_ZERO_EMPTY,
                W4_CREATED_EMPTY,
                (100_000_000, 701_082_553, 600_687_592),
            ),
            (
                W4,
                Some(18),
                Shape::Empty,
                W4_SKIPPED_EMPTY,
                W4_ZERO_EMPTY,
                W4_CREATED_EMPTY,
                (100_000_000, 701_082_553, 600_687_592),
            ),
            (
                W4,
                Some(19),
                Shape::Empty,
                W4_SKIPPED_EMPTY,
                W4_ZERO_EMPTY,
                W4_CREATED_EMPTY,
                (100_000_000, 701_082_553, 600_614_258),
            ),
            (
                W4,
                None,
                Shape::Comment,
                W4_SKIPPED_COMMENT,
                W4_ZERO_COMMENT,
                W4_CREATED_COMMENT,
                (100_000_000, 701_082_553, 600_589_724),
            ),
            (
                W4,
                None,
                Shape::Payload,
                W4_SKIPPED_PAYLOAD,
                W4_ZERO_PAYLOAD,
                W4_CREATED_PAYLOAD,
                (100_000_000, 701_082_553, 600_567_858),
            ),
            (
                W4,
                None,
                Shape::StateInit,
                W4_SKIPPED_INIT,
                W4_ZERO_INIT,
                W4_CREATED_INIT,
                (100_000_000, 701_082_553, 600_493_324),
            ),
            (
                W4,
                Some(2),
                Shape::StateInit,
                W4_SKIPPED_INIT,
                W4_ZERO_INIT,
                W4_CREATED_INIT,
                (100_000_000, 701_082_553, 600_626_925),
            ),
            (
                W5,
                Some(18),
                Shape::Comment,
                W5_SKIPPED_COMMENT,
                W5_ZERO_COMMENT,
                W5_CREATED_COMMENT,
                (5_000_000_000, 100_006_637_868, 95_006_230_127),
            ),
            (
                W5,
                Some(2),
                Shape::StateInit,
                W5_SKIPPED_INIT,
                W5_ZERO_INIT,
                W5_CREATED_INIT,
                (5_000_000_000, 100_006_637_868, 95_006_181_727),
            ),
        ];
        for (account, mode, shape, operation, companion, direct, (paid, before, after)) in rows {
            // Both values are above the balance and have the captured length.
            let value = if account.balance == W4.balance {
                1_000_000_000
            } else {
                500_000_000_000
            };
            let label = format!("{mode:?} {shape:?}");
            let fee = operation.composite(companion);
            assert_eq!(fee, direct.total_fees, "{label}");
            let spend = debit_spend(paid, before, after);
            let request = single(value, mode, shape, true);
            let (result, scripted) = run(account, request.clone(), |address| {
                vec![answer(address, operation), answer(address, companion)]
            });
            assert_eq!(
                result,
                Err(short(account, value, Some(fee), Some(spend))),
                "{label}"
            );
            assert_eq!(
                scripted.http.calls(),
                with_companion(operation.block),
                "{label}"
            );
            let emulations = scripted.http.emulations();
            assert_operation_and_companion(&request, account, &emulations[0], &emulations[1]);
        }
    }

    /// The value's encoded length changes the operation's own import fee and
    /// nothing in the companion: on both sides of a byte boundary the
    /// companion is byte-identical and the composite follows the operation.
    #[test]
    fn the_encoded_value_length_changes_only_the_operations_own_fee() {
        // (wallet, largest value of n bytes, its operation, the operation of
        // n + 1 bytes, companion); the answers of each length were captured
        // at another value of that length.
        let boundaries = [
            (
                W4,
                u64::from(u32::MAX),
                W4_SKIPPED_EMPTY,
                W4_SKIPPED_EMPTY_5B,
                W4_ZERO_EMPTY,
            ),
            (
                W5,
                (1_u64 << 40) - 1,
                W5_SKIPPED_EMPTY_5B,
                W5_SKIPPED_EMPTY_6B,
                W5_ZERO_EMPTY,
            ),
        ];
        for (account, below, shorter, longer, companion) in boundaries {
            let mut companions = Vec::new();
            for (value, operation) in [(below, shorter), (below + 1, longer)] {
                let request = single(value, None, Shape::Empty, true);
                let (result, scripted) = run(account, request.clone(), |address| {
                    vec![answer(address, operation), answer(address, companion)]
                });
                // Mode 3 adds the companion's forwarding remainder, which
                // the value's length does not change.
                let fee = operation.composite(companion);
                let spend = fee - companion.action_fees + companion.forwarding;
                assert_eq!(result, Err(short(account, value, Some(fee), Some(spend))));
                let emulations = scripted.http.emulations();
                assert_operation_and_companion(&request, account, &emulations[0], &emulations[1]);
                companions.push(emulations[1]["boc"].clone());
            }
            assert_eq!(companions[0], companions[1]);
            // One more value byte costs only its import: 8 bits at 66.67.
            let delta = longer.composite(companion) - shorter.composite(companion);
            assert!((533..=534).contains(&delta), "{delta}");
        }
        // The direct quote at 5 bytes on W5 matches its composite exactly,
        // and so does the spend that it debited (5e9, captured balances).
        assert_eq!(
            W5_SKIPPED_EMPTY_5B.composite(W5_ZERO_EMPTY),
            W5_CREATED_EMPTY_5B.total_fees
        );
        let request = single(500_000_000_000, None, Shape::Empty, true);
        let (result, _) = run(W5, request, |address| {
            vec![
                answer(address, W5_SKIPPED_EMPTY_5B),
                answer(address, W5_ZERO_EMPTY),
            ]
        });
        let spend = debit_spend(5_000_000_000, 100_006_637_868, 95_006_169_060);
        assert_eq!(spend, 468_808);
        assert_eq!(
            result,
            Err(short(
                W5,
                500_000_000_000,
                Some(W5_CREATED_EMPTY_5B.total_fees),
                Some(spend)
            ))
        );
        // A created 3-byte and 4-byte value differ only by their import fee.
        assert_eq!(
            W4_CREATED_EMPTY.total_fees - W4_CREATED_EMPTY_3B.total_fees,
            533
        );
        assert_eq!(
            W4_CREATED_EMPTY.action_fees,
            W4_CREATED_EMPTY_3B.action_fees
        );
    }

    /// The captured mode-3 delivery boundary at `W4`'s earlier block, both
    /// sides captured at `B = 701082553`: 700614283 is the largest value whose
    /// message the wallet created, with the wallet ending at 0, and it is the
    /// opt-in success whose spend `S = 468270` meets the balance exactly
    /// (`B = V + S`). From 700614284 (`B = V + S - 1`) the wallet skipped the
    /// message although `V + F < B`; there the opt-in preview is the funds
    /// refusal with the composite fee and spend, no longer a fee-less
    /// emulation refusal. The default preview, which used to succeed there
    /// with the raw skipped fee, gives the emulation refusal without asking
    /// for a companion.
    #[test]
    fn the_captured_skip_window_is_refused_by_the_spend() {
        let fee = W4_EARLIER_SKIPPED.composite(W4_EARLIER_ZERO);
        assert_eq!(fee, W4_EARLIER_CREATED.total_fees);
        let created = 700_614_283;
        // The created answer's balances: 701082553 before, 0 after.
        let spend = debit_spend(created, 701_082_553, 0);
        assert_eq!(spend, 468_270);
        assert_eq!(created + spend, W4.balance);

        let opted = single(created, None, Shape::Empty, true);
        let (result, scripted) = run(W4, opted.clone(), |address| {
            vec![answer(address, W4_EARLIER_CREATED)]
        });
        assert_eq!(
            result,
            Ok(expected_quote(&opted, W4, W4_EARLIER_CREATED, spend))
        );
        assert_eq!(scripted.http.calls(), UNTIL_OPERATION);
        let default = single(created, None, Shape::Empty, false);
        let (result, scripted) = run(W4, default.clone(), |address| {
            vec![answer(address, W4_EARLIER_CREATED)]
        });
        assert_eq!(
            result,
            Ok(expected_preview(&default, W4, W4_EARLIER_CREATED))
        );
        assert_eq!(scripted.http.calls(), UNTIL_OPERATION);

        // The first skipped value and the old `B - F - 1`, where even the
        // composite fee fits, and the last value below the raw-fee refusal,
        // all captured skipped.
        let raw = W4_EARLIER_SKIPPED.total_fees;
        for value in [created + 1, W4.balance - fee - 1, W4.balance - raw - 1] {
            assert!(value + raw < W4.balance);
            let (result, scripted) = run(W4, single(value, None, Shape::Empty, true), |address| {
                vec![
                    answer(address, W4_EARLIER_SKIPPED),
                    answer(address, W4_EARLIER_ZERO),
                ]
            });
            assert_eq!(
                result,
                Err(short_for_fees(W4, value, fee, Some(fee), Some(spend))),
                "{value}"
            );
            assert_eq!(
                scripted.http.calls(),
                with_companion(W4_EARLIER_SKIPPED.block)
            );

            let (default, scripted) =
                run(W4, single(value, None, Shape::Empty, false), |address| {
                    vec![answer(address, W4_EARLIER_SKIPPED)]
                });
            assert_eq!(default, Err(rejected(NONE_CREATED)), "{value}");
            assert_eq!(scripted.http.calls(), UNTIL_OPERATION);
        }
    }

    /// On the captured skipped rows the composite spend meets the engine's
    /// `V + S > B` check exactly: from `B = V + S - 1` down the opt-in preview
    /// refuses with the fee and the spend. At `B = V + S` and above the spend
    /// fits, and the skipped answer, reused there although the chain created
    /// those values (synthetic), stays the fee-less emulation refusal: a skip
    /// is never a success. The default preview keeps its funds refusal at its
    /// raw skipped fee and above; below it, where it used to succeed, it is
    /// the emulation refusal.
    #[test]
    fn the_engine_equality_holds_on_the_captured_composite_spend() {
        let raw = W4_EARLIER_SKIPPED.total_fees;
        let fee = W4_EARLIER_SKIPPED.composite(W4_EARLIER_ZERO);
        let spend = 468_270;
        let funds = |value| spend_refusal(W4, value, fee, spend);
        // Value, opt-in result, default result.
        let rows = [
            (
                W4.balance - spend - 1,
                rejected(NONE_CREATED),
                rejected(NONE_CREATED),
            ),
            (
                W4.balance - spend,
                rejected(NONE_CREATED),
                rejected(NONE_CREATED),
            ),
            (
                W4.balance - spend + 1,
                funds(W4.balance - spend + 1),
                rejected(NONE_CREATED),
            ),
            (
                W4.balance - fee - 1,
                funds(W4.balance - fee - 1),
                rejected(NONE_CREATED),
            ),
            (
                W4.balance - fee,
                funds(W4.balance - fee),
                rejected(NONE_CREATED),
            ),
            (
                W4.balance - raw - 1,
                funds(W4.balance - raw - 1),
                rejected(NONE_CREATED),
            ),
            (
                W4.balance - raw,
                funds(W4.balance - raw),
                short_for_fees(W4, W4.balance - raw, raw, None, None),
            ),
            (
                W4.balance,
                funds(W4.balance),
                short_for_fees(W4, W4.balance, raw, None, None),
            ),
            (
                1_000_000_000,
                funds(1_000_000_000),
                short(W4, 1_000_000_000, None, None),
            ),
        ];
        assert_eq!(W4.balance - spend + 1, 700_614_284);
        assert_eq!(W4.balance - fee, 700_663_173);
        assert_eq!(W4.balance - raw - 1, 700_685_950);
        for (value, opted, default) in rows {
            let (result, scripted) = run(W4, single(value, None, Shape::Empty, true), |address| {
                vec![
                    answer(address, W4_EARLIER_SKIPPED),
                    answer(address, W4_EARLIER_ZERO),
                ]
            });
            assert_eq!(result, Err(opted), "{value}");
            assert_eq!(
                scripted.http.calls(),
                with_companion(W4_EARLIER_SKIPPED.block),
                "{value}"
            );

            let above = value > W4.balance;
            let (result, scripted) = run(W4, single(value, None, Shape::Empty, false), |address| {
                if above {
                    Vec::new()
                } else {
                    vec![answer(address, W4_EARLIER_SKIPPED)]
                }
            });
            assert_eq!(result, Err(default), "{value}");
            let expected: &[Call] = if above {
                &[Call::Account]
            } else {
                &UNTIL_OPERATION
            };
            assert_eq!(scripted.http.calls(), expected, "{value}");
        }
    }

    /// Synthetic provider balances around captured answers: a created
    /// operation refuses exactly when its value plus its spend exceeds the
    /// balance, for each fee kind, with the fee and the spend, and succeeds
    /// with the spend at equality and above. A mode-2 or mode-18 message
    /// whose balance lies between `V + S` and `V + F` succeeds, which the fee
    /// comparison would refuse. A value above the balance carries both
    /// amounts. The default preview at the same balances keeps its fee
    /// comparison and reports no spend. A skipped operation's composite
    /// spend draws the same line: one nanogram short refuses, and where the
    /// spend fits the skip stays the emulation refusal. The chain cannot
    /// produce these answers at these balances, so the rows check the
    /// classifier against the protocol's boundary, not chain behaviour.
    #[test]
    fn the_engine_equality_boundary_is_the_spend() {
        let value = 100_000_000;
        let fee = W4_CREATED_EMPTY.total_fees;
        // The spends that the captured 1e8 answers debited: 600614258 after
        // for modes 3 and 19, 600687592 for modes 2 and 18.
        let pays = debit_spend(value, 701_082_553, 600_614_258);
        let kept = debit_spend(value, 701_082_553, 600_687_592);
        assert_eq!((pays, kept), (468_295, 394_961));
        assert!(kept < fee && fee < pays);
        // Balance, whether the opt-in and the default previews succeed.
        let paying = [
            (value - 1, false, false),
            (value + fee - 1, false, false),
            (value + fee, false, false),
            (value + fee + 1, false, true),
            (value + pays - 1, false, true),
            (value + pays, true, true),
            (value + pays + 1, true, true),
        ];
        let keeping = [
            (value - 1, false, false),
            (value + kept - 1, false, false),
            (value + kept, true, false),
            (value + kept + 1, true, false),
            (value + fee - 1, true, false),
            (value + fee, true, false),
            (value + fee + 1, true, true),
        ];
        let modes = [
            (None, pays, &paying),
            (Some(3), pays, &paying),
            (Some(19), pays, &paying),
            (Some(2), kept, &keeping),
            (Some(18), kept, &keeping),
        ];
        for (mode, spend, rows) in modes {
            for &(balance, opted_succeeds, default_succeeds) in rows {
                let label = format!("{mode:?} {balance}");
                let account = Account { balance, ..W4 };
                let request = single(value, mode, Shape::Empty, true);
                let (opted, scripted) = run(account, request.clone(), |address| {
                    vec![answer(address, W4_CREATED_EMPTY)]
                });
                assert_eq!(scripted.http.calls(), UNTIL_OPERATION, "{label}");
                if opted_succeeds {
                    assert_eq!(
                        opted,
                        Ok(expected_quote(&request, account, W4_CREATED_EMPTY, spend)),
                        "{label}"
                    );
                } else {
                    assert_eq!(
                        opted,
                        Err(spend_refusal(account, value, fee, spend)),
                        "{label}"
                    );
                }

                let default = single(value, mode, Shape::Empty, false);
                let above = balance < value;
                let (result, _) = run(account, default.clone(), |address| {
                    if above {
                        Vec::new()
                    } else {
                        vec![answer(address, W4_CREATED_EMPTY)]
                    }
                });
                let expected = if default_succeeds {
                    Ok(expected_preview(&default, account, W4_CREATED_EMPTY))
                } else if above {
                    Err(short(account, value, None, None))
                } else {
                    Err(short_for_fees(account, value, fee, None, None))
                };
                assert_eq!(result, expected, "{label}");
            }
        }

        // Skipped operations priced by their composite, with the spend of
        // the same block's created answer: (wallet, mode, shape, value,
        // operation, companion, spend).
        let composites = [
            (
                W4,
                Some(19),
                Shape::Empty,
                1_000_000_000,
                W4_SKIPPED_EMPTY,
                W4_ZERO_EMPTY,
                pays,
            ),
            (
                W4,
                Some(2),
                Shape::StateInit,
                1_000_000_000,
                W4_SKIPPED_INIT,
                W4_ZERO_INIT,
                debit_spend(value, 701_082_553, 600_626_925),
            ),
            (
                W5,
                Some(18),
                Shape::Comment,
                500_000_000_000,
                W5_SKIPPED_COMMENT,
                W5_ZERO_COMMENT,
                debit_spend(5_000_000_000, 100_006_637_868, 95_006_230_127),
            ),
        ];
        for (wallet, mode, shape, value, operation, companion, spend) in composites {
            let fee = operation.composite(companion);
            let mut balances = vec![
                (value + spend - 1, false),
                (value + spend, true),
                (value + spend + 1, true),
            ];
            if spend < fee {
                // Between `V + S` and `V + F`, where the fee would refuse.
                balances.extend([(value + fee - 1, true), (value + fee, true)]);
            }
            for (balance, fits) in balances {
                let label = format!("{mode:?} {shape:?} {balance}");
                let account = Account { balance, ..wallet };
                let (result, scripted) =
                    run(account, single(value, mode, shape, true), |address| {
                        vec![answer(address, operation), answer(address, companion)]
                    });
                let expected = if fits {
                    rejected(NONE_CREATED)
                } else {
                    spend_refusal(account, value, fee, spend)
                };
                assert_eq!(result, Err(expected), "{label}");
                assert_eq!(
                    scripted.http.calls(),
                    with_companion(operation.block),
                    "{label}"
                );
            }
        }
    }

    /// A created affordable operation is the default preview with its spend:
    /// the same emulation, fee and requests, with no companion, and the
    /// spend that the captured answer debited from the wallet beyond the
    /// value, for every fee kind, message shape, wallet and value length.
    #[test]
    fn a_created_affordable_operation_is_the_default_preview() {
        // Wallet, mode, shape, value, answer, and the answer's captured
        // balances before and after.
        let rows = [
            (
                W4,
                None,
                Shape::Empty,
                100_000_000,
                W4_CREATED_EMPTY,
                (701_082_553, 600_614_258),
            ),
            (
                W4,
                Some(3),
                Shape::Empty,
                100_000_000,
                W4_CREATED_EMPTY,
                (701_082_553, 600_614_258),
            ),
            (
                W4,
                Some(2),
                Shape::Empty,
                100_000_000,
                W4_CREATED_EMPTY,
                (701_082_553, 600_687_592),
            ),
            (
                W4,
                Some(18),
                Shape::Empty,
                100_000_000,
                W4_CREATED_EMPTY,
                (701_082_553, 600_687_592),
            ),
            (
                W4,
                Some(19),
                Shape::Empty,
                100_000_000,
                W4_CREATED_EMPTY,
                (701_082_553, 600_614_258),
            ),
            (
                W4,
                None,
                Shape::Empty,
                10_000_000,
                W4_CREATED_EMPTY_3B,
                (701_082_553, 690_614_791),
            ),
            (
                W4,
                None,
                Shape::Comment,
                100_000_000,
                W4_CREATED_COMMENT,
                (701_082_553, 600_589_724),
            ),
            (
                W4,
                None,
                Shape::Payload,
                100_000_000,
                W4_CREATED_PAYLOAD,
                (701_082_553, 600_567_858),
            ),
            (
                W4,
                None,
                Shape::StateInit,
                100_000_000,
                W4_CREATED_INIT,
                (701_082_553, 600_493_324),
            ),
            (
                W4,
                Some(2),
                Shape::StateInit,
                100_000_000,
                W4_CREATED_INIT,
                (701_082_553, 600_626_925),
            ),
            (
                W4,
                None,
                Shape::Empty,
                100_000_000,
                W4_EARLIER_CREATED,
                (701_082_553, 600_614_283),
            ),
            (
                W5,
                None,
                Shape::Empty,
                5_000_000_000,
                W5_CREATED_EMPTY_5B,
                (100_006_637_868, 95_006_169_060),
            ),
            (
                W5,
                Some(18),
                Shape::Comment,
                5_000_000_000,
                W5_CREATED_COMMENT,
                (100_006_637_868, 95_006_230_127),
            ),
            (
                W5,
                Some(2),
                Shape::StateInit,
                5_000_000_000,
                W5_CREATED_INIT,
                (100_006_637_868, 95_006_181_727),
            ),
        ];
        for (account, mode, shape, value, root, (before, after)) in rows {
            let label = format!("{mode:?} {shape:?} {value}");
            let spend = debit_spend(value, before, after);
            let opted_request = single(value, mode, shape, true);
            let (opted, opted_run) = run(account, opted_request.clone(), |address| {
                vec![answer(address, root)]
            });
            let default_request = single(value, mode, shape, false);
            let (default, default_run) = run(account, default_request.clone(), |address| {
                vec![answer(address, root)]
            });
            assert_eq!(
                opted,
                Ok(expected_quote(&opted_request, account, root, spend)),
                "{label}"
            );
            assert_eq!(
                default,
                Ok(expected_preview(&default_request, account, root)),
                "{label}"
            );
            let opted = opted.expect("affordable preview succeeds");
            assert_eq!(
                Ok(SendPreview {
                    operation_spend_nanograms: None,
                    ..opted
                }),
                default,
                "{label}"
            );
            let requests = |scripted: &Scripted| {
                scripted
                    .http
                    .requests()
                    .into_iter()
                    .map(|request| (request.id.value, request.url, request.body))
                    .collect::<Vec<_>>()
            };
            assert_eq!(requests(&opted_run), requests(&default_run), "{label}");
            assert_eq!(opted_run.http.calls(), UNTIL_OPERATION, "{label}");
        }
    }

    /// A TON Connect preview never asks for the operation's fee: above the
    /// balance it still ends after the account read.
    #[test]
    fn ton_connect_previews_keep_the_default_route() {
        let scripted = Scripted::new(W4, |_| Vec::new());
        let request = SendRequest {
            operation_id: NonEmptyString::try_from("ton-connect").expect("operation ID"),
            force: false,
            intent: single(1_000_000_000, Some(2), Shape::Empty, true).intent,
        };
        let result = block_on(scripted.client.preview_ton_connect(request));
        assert_eq!(result, Err(short(W4, 1_000_000_000, None, None)));
        assert_eq!(scripted.http.calls(), [Call::Account]);
    }

    /// An intent that sends the whole balance ignores the flag and takes the
    /// default route in mode 130 with its delivery check: a created answer
    /// succeeds with its fee and no spend, and a skipped one, which used to
    /// succeed too, is the emulation refusal, with the same requests and no
    /// companion either way. The captured mode-3 answers stand in for the
    /// whole-balance message (synthetic reuse).
    #[test]
    fn a_whole_balance_intent_ignores_the_flag() {
        let whole = |estimate_shortfall| {
            let mut message = message(1, None, Shape::Empty);
            message.amount = SendAmount::All;
            request(vec![message], estimate_shortfall)
        };
        let rows = [
            (W4_EARLIER_CREATED, None),
            (W4_EARLIER_SKIPPED, Some(rejected(NONE_CREATED))),
        ];
        for (root, refusal) in rows {
            let (opted, opted_run) = run(W4, whole(true), |address| vec![answer(address, root)]);
            let (default, default_run) =
                run(W4, whole(false), |address| vec![answer(address, root)]);
            assert_eq!(opted, default);
            match refusal {
                None => {
                    let preview = opted.expect("a created whole-balance preview succeeds");
                    assert_eq!(
                        preview.emulation.wallet_fees_nanograms,
                        decimal(root.total_fees)
                    );
                    assert_eq!(preview.operation_spend_nanograms, None);
                }
                Some(error) => assert_eq!(opted, Err(error)),
            }
            assert_eq!(
                opted_run.http.requests(),
                default_run.http.requests(),
                "same requests"
            );
            assert_eq!(opted_run.http.calls(), UNTIL_OPERATION);
            assert_eq!(
                decode(&opted_run.http.emulations()[0]).wallet.msgs_modes,
                [130]
            );
        }
    }

    /// Every value of the measured skip window, from the first skipped value
    /// to the last one below the raw-fee refusal, sampled at a fixed stride
    /// together with the captured interior values, passes the unchanged funds
    /// check and is now the emulation refusal without a fee, after the same
    /// three requests and identifiers. The neighbours keep their outcomes:
    /// the largest created value previews exactly as before, and `B - raw`
    /// keeps the raw-fee funds refusal.
    #[test]
    fn default_previews_refuse_the_captured_skip_window() {
        let raw = W4_EARLIER_SKIPPED.total_fees;
        let first = 700_614_284;
        let last = W4.balance - raw - 1;
        assert_eq!(last, 700_685_950);
        let values = (first..=last)
            .step_by(7_166)
            .chain([700_663_172, 700_663_173, 700_663_174, last])
            .collect::<Vec<_>>();
        assert_eq!(values.len(), 15);
        for value in values {
            // The funds check that runs first lets the value pass.
            assert_eq!(
                funds_refusal(
                    &decimal(W4.balance),
                    &decimal(value),
                    &decimal(raw),
                    None,
                    None
                ),
                None,
                "{value}"
            );
            let request = single(value, None, Shape::Empty, false);
            let (result, scripted) = run(W4, request.clone(), |address| {
                vec![answer(address, W4_EARLIER_SKIPPED)]
            });
            assert_eq!(result, Err(rejected(NONE_CREATED)), "{value}");
            assert_eq!(
                scripted.http.requests(),
                expected_requests(&request, W4),
                "{value}"
            );
        }

        let created = single(first - 1, None, Shape::Empty, false);
        let (result, scripted) = run(W4, created.clone(), |address| {
            vec![answer(address, W4_EARLIER_CREATED)]
        });
        assert_eq!(
            result,
            Ok(expected_preview(&created, W4, W4_EARLIER_CREATED))
        );
        assert_eq!(scripted.http.requests(), expected_requests(&created, W4));

        let value = last + 1;
        let request = single(value, None, Shape::Empty, false);
        let (result, scripted) = run(W4, request.clone(), |address| {
            vec![answer(address, W4_EARLIER_SKIPPED)]
        });
        assert_eq!(result, Err(short_for_fees(W4, value, raw, None, None)));
        assert_eq!(scripted.http.requests(), expected_requests(&request, W4));
    }

    /// A default preview needs every message created: a partial delivery of
    /// one or two messages is refused with the opt-in route's diagnostic, a
    /// batch with none created like a single skipped message, and a created
    /// batch succeeds. The two-message answers are synthetic.
    #[test]
    fn default_previews_refuse_a_partial_delivery() {
        let one = Root {
            delivery: (1, 1, 1),
            ..W4_CREATED_EMPTY
        };
        for estimate_shortfall in [false, true] {
            let (result, scripted) = run(
                W4,
                single(100_000_000, None, Shape::Empty, estimate_shortfall),
                |address| vec![answer(address, one)],
            );
            assert_eq!(result, Err(rejected(ONLY_SOME)), "{estimate_shortfall}");
            assert_eq!(scripted.http.calls(), UNTIL_OPERATION);
        }

        let two = batch();
        let rows = [
            ((2, 1, 1), Err(rejected(ONLY_SOME))),
            ((2, 0, 1), Err(rejected(ONLY_SOME))),
            ((2, 2, 0), Err(rejected(NONE_CREATED))),
            ((2, 0, 2), Ok(expected_preview(&two, W4, W4_CREATED_TWO))),
        ];
        for (delivery, expected) in rows {
            let root = Root {
                delivery,
                ..W4_CREATED_TWO
            };
            let (result, scripted) = run(W4, two.clone(), |address| vec![answer(address, root)]);
            assert_eq!(result, expected, "{delivery:?}");
            assert_eq!(
                scripted.http.requests(),
                expected_requests(&two, W4),
                "{delivery:?}"
            );
        }
    }

    /// A TON Connect batch takes the default route: it succeeds only when the
    /// wallet created every message, and the same client previews again
    /// after each refusal. The two-message answers are synthetic.
    #[test]
    fn ton_connect_batches_need_every_message_created() {
        let rows = [
            ((2, 0, 2), None),
            ((2, 1, 1), Some(rejected(ONLY_SOME))),
            ((2, 0, 2), None),
            ((2, 2, 0), Some(rejected(NONE_CREATED))),
            ((2, 0, 2), None),
        ];
        let scripted = Scripted::new(W4, |address| {
            rows.iter()
                .map(|(delivery, _)| {
                    answer(
                        address,
                        Root {
                            delivery: *delivery,
                            ..W4_CREATED_TWO
                        },
                    )
                })
                .collect()
        });
        let intent = request(
            vec![
                message(100_000_000, None, Shape::Empty),
                message(200_000_000, Some(3), Shape::Payload),
            ],
            false,
        );
        for (index, (delivery, refusal)) in rows.into_iter().enumerate() {
            let result = block_on(scripted.client.preview_ton_connect(SendRequest {
                operation_id: NonEmptyString::try_from("ton-connect").expect("operation ID"),
                force: false,
                intent: intent.intent.clone(),
            }));
            assert!(
                scripted
                    .client
                    .lock()
                    .expect("state")
                    .active_preview
                    .is_none(),
                "the preview slot is finished"
            );
            match refusal {
                None => assert_eq!(
                    result,
                    Ok(expected_preview(&intent, W4, W4_CREATED_TWO)),
                    "{index}"
                ),
                Some(error) => assert_eq!(result, Err(error), "{index} {delivery:?}"),
            }
            let calls = scripted.http.calls();
            assert_eq!(calls.len(), (index + 1) * 3);
            assert_eq!(calls[index * 3..], UNTIL_OPERATION);
        }
        assert_eq!(scripted.unused_answers(), 0);
    }

    /// Without usable counters the root's `out_msgs` list decides: a list
    /// with the request's length is the unchanged preview, an empty or short
    /// one is refused, and neither record usable fails. Usable counters
    /// decide alone, whatever the list holds. The edited rows are synthetic.
    #[test]
    fn default_previews_read_the_output_list_only_without_usable_counters() {
        type Edit = fn(&mut serde_json::Value);
        let request = || single(100_000_000, None, Shape::Empty, false);
        let base = Ok(expected_preview(&request(), W4, W4_CREATED_EMPTY));
        let keep: Edit = |_| {};
        let counters: [Edit; 7] = [
            |root| {
                let action = root["description"]["action"]
                    .as_object_mut()
                    .expect("action");
                for field in ["tot_actions", "skipped_actions", "msgs_created"] {
                    let _ = action.remove(field);
                }
            },
            |root| root["description"]["action"]["msgs_created"] = (-1).into(),
            |root| root["description"]["action"]["tot_actions"] = "one".into(),
            |root| root["description"]["action"]["msgs_created"] = 1.5.into(),
            |root| root["description"]["action"]["skipped_actions"] = 65_536.into(),
            |root| {
                root["description"]["action"]["skipped_actions"] = "18446744073709551616".into();
            },
            |root| root["description"]["action"]["msgs_created"] = serde_json::Value::Null,
        ];
        let empty: Edit = |root| root["out_msgs"] = serde_json::json!([]);
        let unusable: [Edit; 5] = [
            |root| {
                let _ = root.as_object_mut().expect("root").remove("out_msgs");
            },
            |root| root["out_msgs"] = serde_json::Value::Null,
            |root| root["out_msgs"] = serde_json::json!({ "0": {} }),
            |root| root["out_msgs"] = "[{}]".into(),
            |root| root["out_msgs"] = 1.into(),
        ];
        let reply = |root: Root, counters: Edit, list: Edit| {
            move |address: &str| {
                let mut body = answer_json(address, root);
                counters(&mut body["transactions"]["root"]);
                list(&mut body["transactions"]["root"]);
                vec![Reply::Json(200, body)]
            }
        };

        for (index, counters) in counters.into_iter().enumerate() {
            let (result, _) = run(W4, request(), reply(W4_CREATED_EMPTY, counters, keep));
            assert_eq!(result, base, "counters {index}, created list");
            let (result, _) = run(W4, request(), reply(W4_CREATED_EMPTY, counters, empty));
            assert_eq!(
                result,
                Err(rejected(NONE_CREATED)),
                "counters {index}, empty list"
            );
            for (list_index, list) in unusable.into_iter().enumerate() {
                let (result, scripted) =
                    run(W4, request(), reply(W4_CREATED_EMPTY, counters, list));
                assert_eq!(
                    result,
                    Err(unreported()),
                    "counters {index}, list {list_index}"
                );
                assert_eq!(scripted.http.requests(), expected_requests(&request(), W4));
            }
        }

        // A two-message list one entry short is partial; the full one is
        // the created batch.
        let short_list: Edit = |root| {
            let _ = root["out_msgs"].as_array_mut().expect("list").pop();
        };
        let (result, _) = run(W4, batch(), reply(W4_CREATED_TWO, counters[0], short_list));
        assert_eq!(result, Err(rejected(ONLY_SOME)));
        let (result, _) = run(W4, batch(), reply(W4_CREATED_TWO, counters[0], keep));
        assert_eq!(result, Ok(expected_preview(&batch(), W4, W4_CREATED_TWO)));

        // Usable counters decide, with no new veto from an unusable or
        // disagreeing list.
        for list in unusable.into_iter().chain([empty]) {
            let (result, _) = run(W4, request(), reply(W4_CREATED_EMPTY, keep, list));
            assert_eq!(result, base);
        }
        let skipped = Root {
            delivery: SKIPPED,
            ..W4_CREATED_EMPTY
        };
        let one_entry: Edit = |root| {
            root["out_msgs"] = serde_json::json!([{ "destination": DESTINATION }]);
        };
        for list in unusable.into_iter().chain([keep, one_entry]) {
            let (result, _) = run(W4, request(), reply(skipped, keep, list));
            assert_eq!(result, Err(rejected(NONE_CREATED)));
        }
    }

    /// Each new refusal finishes the preview: the same client previews a
    /// created operation right after it.
    #[test]
    fn a_preview_after_each_new_refusal_succeeds() {
        let missing: fn(&mut serde_json::Value) = |root| {
            let action = root["description"]["action"]
                .as_object_mut()
                .expect("action");
            for field in ["tot_actions", "skipped_actions", "msgs_created"] {
                let _ = action.remove(field);
            }
            let _ = root.as_object_mut().expect("root").remove("out_msgs");
        };
        let scripted = Scripted::new(W4, |address| {
            vec![
                answer(address, W4_EARLIER_SKIPPED),
                answer(address, W4_CREATED_EMPTY),
                answer(
                    address,
                    Root {
                        delivery: (1, 1, 1),
                        ..W4_CREATED_EMPTY
                    },
                ),
                answer(address, W4_CREATED_EMPTY),
                edited(address, W4_CREATED_EMPTY, missing),
                answer(address, W4_CREATED_EMPTY),
            ]
        });
        let created = single(100_000_000, None, Shape::Empty, false);
        for refusal in [rejected(NONE_CREATED), rejected(ONLY_SOME), unreported()] {
            assert_eq!(scripted.preview(created.clone()), Err(refusal.clone()));
            let next = scripted
                .preview(created.clone())
                .unwrap_or_else(|error| panic!("after {refusal:?}: {error:?}"));
            assert_eq!(
                next.emulation.wallet_fees_nanograms,
                decimal(W4_CREATED_EMPTY.total_fees)
            );
        }
        assert_eq!(scripted.http.calls().len(), 18);
        assert_eq!(scripted.unused_answers(), 0);
    }

    /// A never-deployed zero wallet sends its own `StateInit` with seqno 0
    /// and reads no seqno; the network rejects it before execution, so the
    /// refusal carries no fee, never a zero one. A zero value, which is not
    /// above the balance, keeps the default preview's emulation error.
    #[test]
    fn a_never_deployed_zero_wallet_is_refused_without_a_fee() {
        for status in [AccountStatus::Uninitialized, AccountStatus::Nonexistent] {
            let account = Account {
                status,
                ..NEVER_DEPLOYED
            };
            let request = single(1_000_000_000, None, Shape::Empty, true);
            let (result, scripted) =
                run(account, request.clone(), |address| vec![rejection(address)]);
            assert_eq!(
                result,
                Err(short(account, 1_000_000_000, None, None)),
                "{status:?}"
            );
            assert_eq!(
                scripted.http.calls(),
                [Call::Account, Call::Emulate(None)],
                "{status:?}"
            );
            let operation = decode(&scripted.http.emulations()[0]);
            let config = client_config();
            let (_, own) = derive_wallet_public_state(&config.public_key, config.network)
                .expect("state init derives");
            assert_eq!(
                operation.external.init.map(|init| init.value),
                Some(own),
                "{status:?}"
            );
            assert_eq!(operation.wallet.msg_seqno, 0);
            assert_eq!(
                operation.boc,
                expected_boc(&single(1_000_000_000, None, Shape::Empty, false), account)
            );

            let (opted, _) = run(account, single(0, None, Shape::Empty, true), |address| {
                vec![rejection(address)]
            });
            let (default, _) = run(account, single(0, None, Shape::Empty, false), |address| {
                vec![rejection(address)]
            });
            assert!(
                matches!(opted, Err(WalletClientError::EmulationFailed { .. })),
                "{opted:?}"
            );
            assert_eq!(opted, default);
        }
    }

    /// A deployed zero wallet sends its actual seqno and no `StateInit`; its
    /// rejection carries no fee.
    #[test]
    fn a_deployed_zero_wallet_is_refused_without_a_fee() {
        let request = single(1_000_000_000, None, Shape::Empty, true);
        let (result, scripted) = run(DEPLOYED_ZERO, request, |address| vec![rejection(address)]);
        assert_eq!(result, Err(short(DEPLOYED_ZERO, 1_000_000_000, None, None)));
        assert_eq!(scripted.http.calls(), UNTIL_OPERATION);
        let operation = decode(&scripted.http.emulations()[0]);
        assert!(operation.external.init.is_none());
        assert_eq!(operation.wallet.msg_seqno, DEPLOYED_ZERO.seqno);
        assert_eq!(
            operation.boc,
            expected_boc(
                &single(1_000_000_000, None, Shape::Empty, false),
                DEPLOYED_ZERO
            )
        );
    }

    /// No dust band yields a fee: a balance below the flat gas price is
    /// rejected before execution (captured text); out of gas fails the
    /// compute phase; and a balance that pays for compute but not for the
    /// message skips the companion too. The last two are protocol readings,
    /// scripted with synthetic answers.
    #[test]
    fn dust_wallets_are_refused_without_a_fee() {
        // Above the balance: the funds refusal without a fee.
        let out_of_gas: fn(&mut serde_json::Value) = |root| {
            root["total_fees"] = "200000".into();
            root["description"]["compute_ph"]["success"] = false.into();
            root["description"]["compute_ph"]["exit_code"] = (-14).into();
            root["description"]["action"] = serde_json::Value::Null;
        };
        let accepted = Account {
            balance: 400_000,
            ..DUST
        };
        let starved = Account {
            balance: 200_000,
            ..DUST
        };
        // Synthetic: the captured skipped answer at a dust balance, and its
        // zero-value companion skipped as well.
        let skipped_companion = Root {
            total_fees: 394_469,
            ..W4_EARLIER_SKIPPED
        };
        let (result, scripted) = run(
            DUST,
            single(1_000_000_000, None, Shape::Empty, true),
            |address| vec![rejection(address)],
        );
        assert_eq!(result, Err(short(DUST, 1_000_000_000, None, None)));
        assert_eq!(scripted.http.calls(), UNTIL_OPERATION);
        let (result, scripted) = run(
            starved,
            single(1_000_000_000, None, Shape::Empty, true),
            |address| vec![edited(address, W4_EARLIER_SKIPPED, out_of_gas)],
        );
        assert_eq!(result, Err(short(starved, 1_000_000_000, None, None)));
        assert_eq!(scripted.http.calls(), UNTIL_OPERATION);
        let (result, scripted) = run(
            accepted,
            single(1_000_000_000, None, Shape::Empty, true),
            |address| {
                vec![
                    answer(address, W4_EARLIER_SKIPPED),
                    answer(address, skipped_companion),
                ]
            },
        );
        assert_eq!(result, Err(short(accepted, 1_000_000_000, None, None)));
        assert_eq!(
            scripted.http.calls(),
            with_companion(W4_EARLIER_SKIPPED.block)
        );

        // Not above the balance: the default preview's error where it fails,
        // and the fee-less emulation refusal where it would succeed on a
        // skipped message.
        let (opted, _) = run(DUST, single(1_000, None, Shape::Empty, true), |address| {
            vec![rejection(address)]
        });
        let (default, _) = run(DUST, single(1_000, None, Shape::Empty, false), |address| {
            vec![rejection(address)]
        });
        assert!(
            matches!(opted, Err(WalletClientError::EmulationFailed { .. })),
            "{opted:?}"
        );
        assert_eq!(opted, default);
        let (opted, _) = run(
            starved,
            single(1_000, None, Shape::Empty, true),
            |address| vec![edited(address, W4_EARLIER_SKIPPED, out_of_gas)],
        );
        let (default, _) = run(
            starved,
            single(1_000, None, Shape::Empty, false),
            |address| vec![edited(address, W4_EARLIER_SKIPPED, out_of_gas)],
        );
        assert_eq!(
            opted,
            Err(WalletClientError::EmulationRejected {
                diagnostic: "emulated transfer did not complete successfully".to_owned(),
                compute_exit_code: Some(-14),
                action_result_code: None,
            })
        );
        assert_eq!(opted, default);
        let (opted, scripted) = run(accepted, single(1, None, Shape::Empty, true), |address| {
            vec![
                answer(address, W4_EARLIER_SKIPPED),
                answer(address, skipped_companion),
            ]
        });
        assert_eq!(opted, Err(rejected(NONE_CREATED)));
        assert_eq!(
            scripted.http.calls(),
            with_companion(W4_EARLIER_SKIPPED.block)
        );
    }

    /// An operation emulation that fails, is malformed or cannot prove its
    /// delivery never carries a fee or succeeds. Above the balance it is the
    /// fee-less funds refusal; otherwise it is the default preview's own error
    /// where that fails, and an emulation error where the default preview
    /// accepts an answer whose counters do not prove delivery but whose
    /// output list does.
    #[test]
    fn failed_or_malformed_operation_emulations_never_carry_a_fee() {
        type Case = (&'static str, fn(&str) -> Reply, Option<WalletClientError>);
        let missing = || WalletClientError::EmulationFailed {
            diagnostic: "emulation did not report the wallet's message delivery".to_owned(),
        };
        let cases: [Case; 18] = [
            ("rejected before execution", rejection, None),
            (
                "not accepted (synthetic diagnostic)",
                |_| {
                    Reply::Json(
                        500,
                        serde_json::json!({ "error": "external message was not accepted" }),
                    )
                },
                None,
            ),
            (
                "compute failure",
                |address| {
                    edited(address, W4_CREATED_EMPTY, |root| {
                        root["description"]["compute_ph"]["success"] = false.into();
                        root["description"]["compute_ph"]["exit_code"] = 33.into();
                    })
                },
                None,
            ),
            (
                "action failure",
                |address| {
                    edited(address, W4_CREATED_EMPTY, |root| {
                        root["description"]["action"]["success"] = false.into();
                        root["description"]["action"]["result_code"] = 37.into();
                    })
                },
                None,
            ),
            (
                "aborted",
                |address| {
                    edited(address, W4_CREATED_EMPTY, |root| {
                        root["description"]["aborted"] = true.into();
                    })
                },
                None,
            ),
            (
                "wrong source",
                |_| answer(DESTINATION_B, W4_CREATED_EMPTY),
                None,
            ),
            (
                "missing root",
                |address| {
                    let mut body = answer_json(address, W4_CREATED_EMPTY);
                    body["trace"]["tx_hash"] = "other".into();
                    Reply::Json(200, body)
                },
                None,
            ),
            ("malformed JSON", |_| Reply::Malformed, None),
            ("offline", |_| Reply::Offline, None),
            (
                "missing fee",
                |address| {
                    edited(address, W4_CREATED_EMPTY, |root| {
                        let _ = root.as_object_mut().expect("root").remove("total_fees");
                    })
                },
                None,
            ),
            (
                "missing counters",
                |address| {
                    edited(address, W4_CREATED_EMPTY, |root| {
                        let action = root["description"]["action"]
                            .as_object_mut()
                            .expect("action");
                        for field in ["tot_actions", "skipped_actions", "msgs_created"] {
                            let _ = action.remove(field);
                        }
                    })
                },
                Some(missing()),
            ),
            (
                "negative counter",
                |address| {
                    edited(address, W4_CREATED_EMPTY, |root| {
                        root["description"]["action"]["msgs_created"] = (-1).into();
                    })
                },
                Some(missing()),
            ),
            (
                "non-decimal counter",
                |address| {
                    edited(address, W4_CREATED_EMPTY, |root| {
                        root["description"]["action"]["tot_actions"] = "one".into();
                    })
                },
                Some(missing()),
            ),
            (
                "fractional counter",
                |address| {
                    edited(address, W4_CREATED_EMPTY, |root| {
                        root["description"]["action"]["msgs_created"] = 1.5.into();
                    })
                },
                Some(missing()),
            ),
            (
                "overflowing counter",
                |address| {
                    edited(address, W4_CREATED_EMPTY, |root| {
                        root["description"]["action"]["skipped_actions"] =
                            "18446744073709551616".into();
                    })
                },
                Some(missing()),
            ),
            (
                "missing action phase",
                |address| {
                    edited(address, W4_CREATED_EMPTY, |root| {
                        root["description"]["action"] = serde_json::Value::Null;
                    })
                },
                None,
            ),
            (
                "zero fee",
                |address| {
                    answer(
                        address,
                        Root {
                            total_fees: 0,
                            ..W4_CREATED_EMPTY
                        },
                    )
                },
                Some(WalletClientError::EmulationFailed {
                    diagnostic: "emulated wallet fee is zero".to_owned(),
                }),
            ),
            (
                "only some messages created",
                |address| {
                    answer(
                        address,
                        Root {
                            delivery: (1, 1, 1),
                            ..W4_CREATED_EMPTY
                        },
                    )
                },
                // The default preview used to accept this answer; both
                // previews now give the emulation refusal.
                None,
            ),
        ];
        for (label, reply, below) in cases {
            let (result, scripted) = run(
                W4,
                single(1_000_000_000, None, Shape::Empty, true),
                |address| vec![reply(address)],
            );
            assert_eq!(result, Err(short(W4, 1_000_000_000, None, None)), "{label}");
            assert_eq!(scripted.http.calls(), UNTIL_OPERATION, "{label}");

            let (opted, scripted) = run(
                W4,
                single(100_000_000, None, Shape::Empty, true),
                |address| vec![reply(address)],
            );
            assert_eq!(scripted.http.calls(), UNTIL_OPERATION, "{label}");
            let (default, _) = run(
                W4,
                single(100_000_000, None, Shape::Empty, false),
                |address| vec![reply(address)],
            );
            match below {
                None => {
                    assert!(default.is_err(), "{label}: {default:?}");
                    assert_eq!(opted, default, "{label}");
                }
                Some(error) => {
                    assert!(default.is_ok(), "{label}: {default:?}");
                    assert_eq!(opted, Err(error), "{label}");
                }
            }
        }
    }

    /// A companion that fails, skips, is malformed or does not match the
    /// operation leaves the refusal without a fee, and so does an operation
    /// whose own fee components cannot be composed. Below the balance the raw
    /// skipped fee keeps only the default refusal at and above it.
    #[test]
    fn an_unproved_companion_leaves_the_refusal_without_a_fee() {
        type Case = (&'static str, fn(&str) -> Reply, Option<fn(&str) -> Reply>);
        let cases: [Case; 18] = [
            (
                "companion offline",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|_| Reply::Offline),
            ),
            (
                "companion rejected before execution",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(rejection),
            ),
            (
                "companion malformed",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|_| Reply::Malformed),
            ),
            (
                "companion fee missing",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|a| {
                    edited(a, W4_ZERO_EMPTY, |root| {
                        let _ = root.as_object_mut().expect("root").remove("total_fees");
                    })
                }),
            ),
            (
                "companion action fee malformed",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|a| {
                    edited(a, W4_ZERO_EMPTY, |root| {
                        root["description"]["action"]["total_action_fees"] = "-1".into();
                    })
                }),
            ),
            (
                "companion counters missing",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|a| {
                    edited(a, W4_ZERO_EMPTY, |root| {
                        let _ = root["description"]["action"]
                            .as_object_mut()
                            .expect("action")
                            .remove("msgs_created");
                    })
                }),
            ),
            (
                "companion skipped",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|a| answer(a, W4_SKIPPED_EMPTY)),
            ),
            (
                "companion keeping mode 2 skips",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|a| answer(a, W4_ZERO_EMPTY_KEPT_MODE)),
            ),
            (
                "companion rejected",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|a| {
                    edited(a, W4_ZERO_EMPTY, |root| {
                        root["description"]["compute_ph"]["success"] = false.into();
                        root["description"]["compute_ph"]["exit_code"] = 33.into();
                    })
                }),
            ),
            (
                "companion of another wallet",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|_| answer(DESTINATION_B, W4_ZERO_EMPTY)),
            ),
            (
                "gas mismatch",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|a| {
                    answer(
                        a,
                        Root {
                            gas_used: W4_ZERO_EMPTY.gas_used + 1,
                            ..W4_ZERO_EMPTY
                        },
                    )
                }),
            ),
            (
                "storage mismatch",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|a| {
                    answer(
                        a,
                        Root {
                            storage_fees: W4_ZERO_EMPTY.storage_fees + 1,
                            ..W4_ZERO_EMPTY
                        },
                    )
                }),
            ),
            (
                "block mismatch",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|a| {
                    answer(
                        a,
                        Root {
                            block: W4_ZERO_EMPTY.block + 1,
                            ..W4_ZERO_EMPTY
                        },
                    )
                }),
            ),
            (
                "companion storage phase without its fee",
                |a| answer(a, W4_SKIPPED_EMPTY),
                Some(|a| {
                    edited(a, W4_ZERO_EMPTY, |root| {
                        root["description"]["storage_ph"] =
                            serde_json::json!({ "status_change": "unchanged" });
                    })
                }),
            ),
            (
                "action fee above the operation's total",
                |a| {
                    answer(
                        a,
                        Root {
                            total_fees: 1_000,
                            ..W4_SKIPPED_EMPTY
                        },
                    )
                },
                Some(|a| answer(a, W4_ZERO_EMPTY)),
            ),
            (
                "operation gas malformed",
                |a| {
                    edited(a, W4_SKIPPED_EMPTY, |root| {
                        root["description"]["compute_ph"]["gas_used"] = "3.5e3".into();
                    })
                },
                None,
            ),
            (
                "operation storage phase without its fee",
                |a| {
                    edited(a, W4_SKIPPED_EMPTY, |root| {
                        root["description"]["storage_ph"] =
                            serde_json::json!({ "status_change": "unchanged" });
                    })
                },
                None,
            ),
            (
                "operation storage phase malformed",
                |a| {
                    edited(a, W4_SKIPPED_EMPTY, |root| {
                        root["description"]["storage_ph"] = "26".into();
                    })
                },
                None,
            ),
        ];
        for (label, operation, companion) in cases {
            let (result, scripted) = run(
                W4,
                single(1_000_000_000, None, Shape::Empty, true),
                |address| {
                    let mut replies = vec![operation(address)];
                    replies.extend(companion.map(|companion| companion(address)));
                    replies
                },
            );
            assert_eq!(result, Err(short(W4, 1_000_000_000, None, None)), "{label}");
            let expected = if companion.is_some() {
                with_companion(W4_SKIPPED_EMPTY.block)
            } else {
                UNTIL_OPERATION.to_vec()
            };
            assert_eq!(scripted.http.calls(), expected, "{label}");
        }

        // Not above the balance, with the captured skipped rows: no fee is
        // ever attached; the raw skipped fee keeps the default refusal only.
        let raw = W4_EARLIER_SKIPPED.total_fees;
        let rows = [
            (700_663_173, rejected(NONE_CREATED)),
            (
                W4.balance - raw,
                short_for_fees(W4, W4.balance - raw, raw, None, None),
            ),
        ];
        for (value, expected) in rows {
            let (result, scripted) = run(W4, single(value, None, Shape::Empty, true), |address| {
                vec![answer(address, W4_EARLIER_SKIPPED), Reply::Offline]
            });
            assert_eq!(result, Err(expected), "{value}");
            assert_eq!(
                scripted.http.calls(),
                with_companion(W4_EARLIER_SKIPPED.block)
            );
        }
    }

    /// A root fee that is zero or below its own action fee never composes a
    /// fee or a spend, while the valid answers of the same operation do: a
    /// zero companion total, a companion action fee above its total, and a
    /// zero operation total and action fee. Each refusal keeps its existing
    /// classification, comparing the raw skipped fee like any unproved
    /// companion. The edited rows are synthetic; the captured 1e9 answers
    /// are reused at the other values, which have the same value length.
    #[test]
    fn inconsistent_root_fees_never_compose_a_fee() {
        let fee = W4_SKIPPED_EMPTY.composite(W4_ZERO_EMPTY);
        assert_eq!(fee, W4_CREATED_EMPTY.total_fees, "the valid control");
        // The mode-3 spend of the same block's created 1e8 answer.
        let spend = debit_spend(100_000_000, 701_082_553, 600_614_258);
        let raw = W4_SKIPPED_EMPTY.total_fees;
        let above = 1_000_000_000;
        // Above the balance, the balance itself and the valid fee's boundary.
        let values = [above, W4.balance, W4.balance - fee];
        let unproved = |raw: u64| {
            [
                short(W4, above, None, None),
                short_for_fees(W4, W4.balance, raw, None, None),
                rejected(NONE_CREATED),
            ]
        };
        let rows = [
            (
                "valid control",
                W4_SKIPPED_EMPTY,
                W4_ZERO_EMPTY,
                [
                    short(W4, above, Some(fee), Some(spend)),
                    short_for_fees(W4, W4.balance, fee, Some(fee), Some(spend)),
                    short_for_fees(W4, W4.balance - fee, fee, Some(fee), Some(spend)),
                ],
            ),
            (
                "zero companion total",
                W4_SKIPPED_EMPTY,
                Root {
                    total_fees: 0,
                    ..W4_ZERO_EMPTY
                },
                unproved(raw),
            ),
            (
                "companion action fee above its total",
                W4_SKIPPED_EMPTY,
                Root {
                    total_fees: 1,
                    ..W4_ZERO_EMPTY
                },
                unproved(raw),
            ),
            (
                "zero operation total and action fee",
                Root {
                    total_fees: 0,
                    action_fees: 0,
                    ..W4_SKIPPED_EMPTY
                },
                W4_ZERO_EMPTY,
                unproved(0),
            ),
        ];
        for (label, operation, companion, expected) in rows {
            for (value, expected) in values.into_iter().zip(expected) {
                let (result, scripted) =
                    run(W4, single(value, None, Shape::Empty, true), |address| {
                        vec![answer(address, operation), answer(address, companion)]
                    });
                assert_eq!(result, Err(expected), "{label}: {value}");
                assert_eq!(
                    scripted.http.calls(),
                    with_companion(W4_SKIPPED_EMPTY.block),
                    "{label}: {value}"
                );
            }
        }
    }

    /// Synthetic two-message answers: the composite needs every message
    /// skipped by the operation and created by the companion; a partial
    /// delivery on either side is never priced. The two messages pay their
    /// forwarding fees in different ways (modes 2 and 3), so the composite
    /// fee stands without a spend.
    #[test]
    fn a_short_multi_message_operation_needs_full_delivery_on_both_sides() {
        let operation = Root {
            total_fees: 398_293,
            delivery: (2, 2, 0),
            action_fees: 3_332,
            ..W4_SKIPPED_EMPTY
        };
        let companion = Root {
            total_fees: 441_716,
            delivery: (2, 0, 2),
            action_fees: 48_888,
            forwarding: 146_668,
            ..W4_ZERO_EMPTY
        };
        let two = |values: [u64; 2]| {
            request(
                vec![
                    message(values[0], Some(2), Shape::Empty),
                    message(values[1], None, Shape::Comment),
                ],
                true,
            )
        };
        let short_request = two([600_000_000, 600_000_000]);
        let (result, scripted) = run(W4, short_request.clone(), |address| {
            vec![answer(address, operation), answer(address, companion)]
        });
        assert_eq!(
            result,
            Err(short(
                W4,
                1_200_000_000,
                Some(operation.composite(companion)),
                None
            ))
        );
        let emulations = scripted.http.emulations();
        assert_operation_and_companion(&short_request, W4, &emulations[0], &emulations[1]);
        assert_eq!(decode(&emulations[1]).wallet.msgs_modes, [3, 3]);

        for partial in [(2, 1, 1), (2, 2, 1), (1, 1, 0)] {
            let (result, scripted) = run(W4, short_request.clone(), |address| {
                vec![answer(
                    address,
                    Root {
                        delivery: partial,
                        ..operation
                    },
                )]
            });
            assert_eq!(
                result,
                Err(short(W4, 1_200_000_000, None, None)),
                "{partial:?}"
            );
            assert_eq!(scripted.http.calls(), UNTIL_OPERATION, "{partial:?}");

            let (result, scripted) = run(W4, short_request.clone(), |address| {
                vec![
                    answer(address, operation),
                    answer(
                        address,
                        Root {
                            delivery: partial,
                            ..companion
                        },
                    ),
                ]
            });
            assert_eq!(
                result,
                Err(short(W4, 1_200_000_000, None, None)),
                "{partial:?}"
            );
            assert_eq!(
                scripted.http.calls(),
                with_companion(operation.block),
                "{partial:?}"
            );
        }

        let (result, _) = run(W4, two([100_000_000, 100_000_000]), |address| {
            vec![answer(
                address,
                Root {
                    delivery: (2, 1, 1),
                    ..operation
                },
            )]
        });
        assert_eq!(
            result,
            Err(rejected(
                "emulated wallet created only some of the messages"
            ))
        );
    }

    /// A created operation whose answer does not establish its spend is no
    /// quote: never a success, and neither zero nor the root fee stands in
    /// for the spend. The forwarding fees are missing or malformed, below the
    /// action fee, the action fee is missing, the root fee is below the
    /// action fee, or the spend is zero. The created operation's root fee
    /// still decides the fee comparison's funds refusals, above the balance
    /// and at `V + F >= B`, reported without a spend. The default preview of
    /// the same answer is unchanged. A usable forwarding record prices the
    /// created operation without gas or storage fees, which only the
    /// composite needs. The edited rows are synthetic.
    #[test]
    fn an_unestablished_spend_is_never_a_quote() {
        type Edit = fn(&mut serde_json::Value);
        let keep: Edit = |_| {};
        let at_action_fee = Root {
            total_fees: W4_CREATED_EMPTY.action_fees,
            ..W4_CREATED_EMPTY
        };
        let below_action_fee = Root {
            total_fees: W4_CREATED_EMPTY.action_fees - 1,
            ..W4_CREATED_EMPTY
        };
        // Label, mode, answer and the edit of its root transaction.
        let cases: [(&str, Option<i32>, Root, Edit); 12] = [
            ("forwarding fees absent", None, W4_CREATED_EMPTY, |root| {
                let _ = root["description"]["action"]
                    .as_object_mut()
                    .expect("action")
                    .remove("total_fwd_fees");
            }),
            (
                "forwarding fees null, mode 2",
                Some(2),
                W4_CREATED_EMPTY,
                |root| {
                    root["description"]["action"]["total_fwd_fees"] = serde_json::Value::Null;
                },
            ),
            ("forwarding fees negative", None, W4_CREATED_EMPTY, |root| {
                root["description"]["action"]["total_fwd_fees"] = "-73334".into();
            }),
            (
                "forwarding fees fractional",
                None,
                W4_CREATED_EMPTY,
                |root| {
                    root["description"]["action"]["total_fwd_fees"] = 73_334.5.into();
                },
            ),
            (
                "forwarding fees not decimal",
                None,
                W4_CREATED_EMPTY,
                |root| {
                    root["description"]["action"]["total_fwd_fees"] = "0x11e76".into();
                },
            ),
            ("forwarding fees a list", None, W4_CREATED_EMPTY, |root| {
                root["description"]["action"]["total_fwd_fees"] = serde_json::json!([73_334]);
            }),
            (
                "forwarding fees below the action fee",
                None,
                W4_CREATED_EMPTY,
                |root| {
                    root["description"]["action"]["total_fwd_fees"] = "24443".into();
                },
            ),
            ("action fee absent", None, W4_CREATED_EMPTY, |root| {
                let _ = root["description"]["action"]
                    .as_object_mut()
                    .expect("action")
                    .remove("total_action_fees");
            }),
            ("action fee malformed", Some(18), W4_CREATED_EMPTY, |root| {
                root["description"]["action"]["total_action_fees"] = "x".into();
            }),
            (
                "action phase without fees",
                Some(19),
                W4_CREATED_EMPTY,
                |root| {
                    root["description"]["action"] = serde_json::json!({
                        "success": true,
                        "result_code": 0,
                        "tot_actions": 1,
                        "skipped_actions": 0,
                        "msgs_created": 1,
                    });
                },
            ),
            (
                "root fee below the action fee",
                None,
                below_action_fee,
                keep,
            ),
            ("zero spend", Some(2), at_action_fee, keep),
        ];
        let value = 100_000_000;
        for (label, mode, root, edit) in cases {
            let fee = root.total_fees;
            let (opted, scripted) = run(W4, single(value, mode, Shape::Empty, true), |address| {
                vec![edited(address, root, edit)]
            });
            assert_eq!(opted, Err(unproved_spend()), "{label}");
            assert_eq!(scripted.http.calls(), UNTIL_OPERATION, "{label}");
            let default = single(value, mode, Shape::Empty, false);
            let (result, _) = run(W4, default.clone(), |address| {
                vec![edited(address, root, edit)]
            });
            assert_eq!(result, Ok(expected_preview(&default, W4, root)), "{label}");

            // The fee comparison with the created root fee, no spend.
            let above = 1_000_000_000;
            let (result, _) = run(W4, single(above, mode, Shape::Empty, true), |address| {
                vec![edited(address, root, edit)]
            });
            assert_eq!(result, Err(short(W4, above, Some(fee), None)), "{label}");
            let at_fee = W4.balance - fee;
            let (result, _) = run(W4, single(at_fee, mode, Shape::Empty, true), |address| {
                vec![edited(address, root, edit)]
            });
            assert_eq!(
                result,
                Err(short_for_fees(W4, at_fee, fee, Some(fee), None)),
                "{label}"
            );
        }

        // Usable forwarding fees without gas or storage fees still price
        // the created operation.
        let spend = debit_spend(value, 701_082_553, 600_614_258);
        let edits: [Edit; 3] = [
            |root| {
                let _ = root["description"]["compute_ph"]
                    .as_object_mut()
                    .expect("compute phase")
                    .remove("gas_used");
            },
            |root| {
                let _ = root["description"]
                    .as_object_mut()
                    .expect("description")
                    .remove("storage_ph");
            },
            |root| root["description"]["storage_ph"] = "26".into(),
        ];
        for (index, edit) in edits.into_iter().enumerate() {
            let request = single(value, None, Shape::Empty, true);
            let (result, _) = run(W4, request.clone(), |address| {
                vec![edited(address, W4_CREATED_EMPTY, edit)]
            });
            assert_eq!(
                result,
                Ok(expected_quote(&request, W4, W4_CREATED_EMPTY, spend)),
                "edit {index}"
            );
        }

        // A proved composite fee whose companion does not establish the
        // spend keeps the fee comparison with that fee, without a spend.
        let fee = W4_SKIPPED_EMPTY.composite(W4_ZERO_EMPTY);
        let companions: [Edit; 3] = [
            |root| {
                let _ = root["description"]["action"]
                    .as_object_mut()
                    .expect("action")
                    .remove("total_fwd_fees");
            },
            |root| root["description"]["action"]["total_fwd_fees"] = "x".into(),
            |root| root["description"]["action"]["total_fwd_fees"] = "24443".into(),
        ];
        for (index, edit) in companions.into_iter().enumerate() {
            let rows = [
                (1_000_000_000, short(W4, 1_000_000_000, Some(fee), None)),
                (
                    W4.balance - fee,
                    short_for_fees(W4, W4.balance - fee, fee, Some(fee), None),
                ),
                (W4.balance - fee - 1, rejected(NONE_CREATED)),
            ];
            for (value, expected) in rows {
                let (result, scripted) =
                    run(W4, single(value, None, Shape::Empty, true), |address| {
                        vec![
                            answer(address, W4_SKIPPED_EMPTY),
                            edited(address, W4_ZERO_EMPTY, edit),
                        ]
                    });
                assert_eq!(result, Err(expected), "companion {index}: {value}");
                assert_eq!(
                    scripted.http.calls(),
                    with_companion(W4_SKIPPED_EMPTY.block)
                );
            }
        }
    }

    /// Synthetic two-message answers: messages that share one fee kind are
    /// priced together from the aggregate action and forwarding fees, both
    /// when the batch was created and when its composite prices a skipped
    /// one. Messages whose fee kinds differ get no spend, so their opt-in
    /// preview is no quote, while their default preview succeeds as before.
    #[test]
    fn a_uniform_batch_spends_its_aggregate_forwarding_fees() {
        let two = |modes: [Option<i32>; 2], value: u64, estimate_shortfall: bool| {
            request(
                vec![
                    message(value, modes[0], Shape::Empty),
                    message(value, modes[1], Shape::Empty),
                ],
                estimate_shortfall,
            )
        };
        // `W4_CREATED_TWO`: F 443849, A 48888, T 146668, so F - A + T with
        // +1 and F - A without it.
        let rows = [
            ([None, Some(3)], Some(541_629)),
            ([Some(3), Some(19)], Some(541_629)),
            ([Some(2), Some(18)], Some(394_961)),
            ([Some(2), None], None),
            ([Some(18), Some(19)], None),
        ];
        for (modes, spend) in rows {
            let opted = two(modes, 100_000_000, true);
            let (result, _) = run(W4, opted.clone(), |address| {
                vec![answer(address, W4_CREATED_TWO)]
            });
            let expected = spend.map_or_else(
                || Err(unproved_spend()),
                |spend| Ok(expected_quote(&opted, W4, W4_CREATED_TWO, spend)),
            );
            assert_eq!(result, expected, "{modes:?}");
            let default = two(modes, 100_000_000, false);
            let (result, _) = run(W4, default.clone(), |address| {
                vec![answer(address, W4_CREATED_TWO)]
            });
            assert_eq!(
                result,
                Ok(expected_preview(&default, W4, W4_CREATED_TWO)),
                "{modes:?}"
            );
        }

        // Skipped batch, its companion created with the fees above.
        let operation = Root {
            total_fees: 398_293,
            delivery: (2, 2, 0),
            action_fees: 3_332,
            ..W4_SKIPPED_EMPTY
        };
        let companion = Root {
            delivery: (2, 0, 2),
            ..W4_CREATED_TWO
        };
        let fee = operation.composite(companion);
        assert_eq!(fee, W4_CREATED_TWO.total_fees);
        for (modes, spend) in rows {
            let opted = two(modes, 600_000_000, true);
            let (result, scripted) = run(W4, opted.clone(), |address| {
                vec![answer(address, operation), answer(address, companion)]
            });
            assert_eq!(
                result,
                Err(short(W4, 1_200_000_000, Some(fee), spend)),
                "{modes:?}"
            );
            let emulations = scripted.http.emulations();
            assert_operation_and_companion(&opted, W4, &emulations[0], &emulations[1]);
        }
    }

    /// Modes 2 and 18 take the forwarding fee from the message value, so the
    /// wallet skips a value below that fee whatever its balance: with the
    /// captured zero-value answers at `W4`'s block, the companion prices the
    /// operation's spend, yet the preview stays the fee-less emulation refusal
    /// where that spend fits, never a success or a funds refusal. Only a
    /// (synthetic) balance below the spend makes it the funds refusal. The
    /// one-nanogram value reuses the zero-value answers (synthetic).
    #[test]
    fn a_value_below_its_forwarding_fee_is_never_a_quote() {
        let fee = W4_ZERO_EMPTY_KEPT_MODE.composite(W4_ZERO_EMPTY);
        assert_eq!(fee, W4_ZERO_EMPTY.total_fees);
        // F - A for a message without +1.
        let spend = 392_828;
        for mode in [Some(2), Some(18)] {
            for value in [0, 1] {
                let label = format!("{mode:?} {value}");
                let rows = [
                    (W4, rejected(NONE_CREATED)),
                    (
                        Account {
                            balance: value + spend,
                            ..W4
                        },
                        rejected(NONE_CREATED),
                    ),
                    (
                        Account {
                            balance: value + spend - 1,
                            ..W4
                        },
                        spend_refusal(
                            Account {
                                balance: value + spend - 1,
                                ..W4
                            },
                            value,
                            fee,
                            spend,
                        ),
                    ),
                ];
                for (account, expected) in rows {
                    let request = single(value, mode, Shape::Empty, true);
                    let (result, scripted) = run(account, request.clone(), |address| {
                        vec![
                            answer(address, W4_ZERO_EMPTY_KEPT_MODE),
                            answer(address, W4_ZERO_EMPTY),
                        ]
                    });
                    assert_eq!(result, Err(expected), "{label} {}", account.balance);
                    let emulations = scripted.http.emulations();
                    assert_operation_and_companion(
                        &request,
                        account,
                        &emulations[0],
                        &emulations[1],
                    );
                }
                let (result, scripted) =
                    run(W4, single(value, mode, Shape::Empty, false), |address| {
                        vec![answer(address, W4_ZERO_EMPTY_KEPT_MODE)]
                    });
                assert_eq!(result, Err(rejected(NONE_CREATED)), "{label}");
                assert_eq!(scripted.http.calls(), UNTIL_OPERATION);
            }
        }
    }

    /// The new fields are read leniently: without them, or with unusable
    /// values, a default preview gives exactly the preview it gave before.
    #[test]
    fn default_previews_keep_their_parse_outcome_without_the_new_fields() {
        let request = || single(100_000_000, None, Shape::Empty, false);
        let (base, _) = run(W4, request(), |address| {
            vec![answer(address, W4_CREATED_EMPTY)]
        });
        let base = base.expect("the default preview succeeds");
        let edits: [fn(&mut serde_json::Value); 8] = [
            |root| {
                let action = root["description"]["action"]
                    .as_object_mut()
                    .expect("action");
                for field in [
                    "tot_actions",
                    "skipped_actions",
                    "msgs_created",
                    "total_action_fees",
                    "total_fwd_fees",
                ] {
                    let _ = action.remove(field);
                }
            },
            |root| {
                for field in ["tot_actions", "skipped_actions", "msgs_created"] {
                    root["description"]["action"][field] = (-1).into();
                }
            },
            |root| root["description"]["action"]["total_action_fees"] = 1.5.into(),
            |root| root["description"]["action"]["total_fwd_fees"] = "-73334".into(),
            |root| root["description"]["action"]["total_fwd_fees"] = serde_json::json!([]),
            |root| root["description"]["compute_ph"]["gas_used"] = serde_json::json!([3560]),
            |root| {
                let _ = root["description"]
                    .as_object_mut()
                    .expect("description")
                    .remove("storage_ph");
            },
            |root| root["description"]["storage_ph"] = "26".into(),
        ];
        for (index, edit) in edits.into_iter().enumerate() {
            let (result, scripted) = run(W4, request(), |address| {
                vec![edited(address, W4_CREATED_EMPTY, edit)]
            });
            assert_eq!(result.as_ref(), Ok(&base), "edit {index}");
            assert_eq!(scripted.http.calls(), UNTIL_OPERATION);
        }
    }

    /// Cancelling the preview while its companion is in flight cancels that
    /// request, ends the preview with today's cancellation error, and the
    /// same client previews again afterwards.
    #[test]
    fn cancelling_a_held_companion_cancels_it_and_the_next_preview_runs() {
        let scripted = Scripted::new(W4, |address| {
            vec![
                answer(address, W4_SKIPPED_EMPTY),
                Reply::Held(Box::new(answer(address, W4_ZERO_EMPTY))),
                answer(address, W4_CREATED_EMPTY),
            ]
        });
        let (held_sender, held) = mpsc::channel();
        let (release, release_receiver) = mpsc::channel();
        *scripted.http.hold.lock().expect("hold lock") = Some((held_sender, release_receiver));

        let client = Arc::clone(&scripted.client);
        let preview = std::thread::spawn(move || {
            block_on(client.preview_send(single(1_000_000_000, Some(2), Shape::Empty, true)))
        });
        let companion = held
            .recv_timeout(Duration::from_secs(60))
            .expect("the companion request is held");
        assert_eq!(
            scripted.http.calls(),
            with_companion(W4_SKIPPED_EMPTY.block)
        );
        assert_eq!(
            scripted.http.requests().last().map(|request| request.id),
            Some(companion)
        );

        block_on(scripted.client.cancel_send_preview()).expect("cancel succeeds");
        assert_eq!(scripted.http.cancelled(), [companion]);
        release.send(()).expect("the held request waits");
        assert_eq!(
            preview.join().expect("preview thread"),
            Err(WalletClientError::StateUnavailable)
        );
        assert!(
            scripted
                .client
                .lock()
                .expect("state")
                .active_preview
                .is_none()
        );

        let next = scripted
            .preview(single(100_000_000, None, Shape::Empty, true))
            .expect("the next preview succeeds");
        assert_eq!(
            next.emulation.wallet_fees_nanograms,
            decimal(W4_CREATED_EMPTY.total_fees)
        );
        assert_eq!(scripted.http.calls()[4..], UNTIL_OPERATION);
        assert_eq!(scripted.http.cancelled(), [companion]);
        assert_eq!(scripted.unused_answers(), 0);
    }

    /// A frozen or unknown account above the balance keeps the funds refusal
    /// without a fee after the account read; below it, the default error.
    #[test]
    fn frozen_or_unknown_accounts_above_the_balance_are_refused_without_a_fee() {
        for status in [AccountStatus::Frozen, AccountStatus::Unknown] {
            let account = Account { status, ..W4 };
            let (result, scripted) = run(
                account,
                single(1_000_000_000, None, Shape::Empty, true),
                |_| Vec::new(),
            );
            assert_eq!(
                result,
                Err(short(account, 1_000_000_000, None, None)),
                "{status:?}"
            );
            assert_eq!(scripted.http.calls(), [Call::Account]);

            let (opted, _) = run(account, single(1, None, Shape::Empty, true), |_| Vec::new());
            let (default, _) = run(account, single(1, None, Shape::Empty, false), |_| {
                Vec::new()
            });
            assert_eq!(
                opted,
                Err(WalletClientError::SendAccountUnavailable { status })
            );
            assert_eq!(opted, default);
        }
    }
}
