//! Wallet transfer construction and signing.
//!
//! The wallet client passes mnemonic bytes to this private module only after
//! host authorization. The module returns a signed BOC and its normalized
//! external-message hash in standard padded Base64.

use std::str::Utf8Error;

use ton::block_tlb::{
    CommonMsgInfo, CommonMsgInfoExtIn, CommonMsgInfoInt, Msg, SEND_MODE_CARRY_ALL_BALANCE,
    SEND_MODE_IGNORE_ERRORS, SEND_MODE_PAY_FEES_SEPARATELY, StateInit,
};
use ton::errors::TonError;
use ton::tep::snake_data::SnakeData;
use ton::ton_core::cell::TonCell;
use ton::ton_core::errors::TonCoreError;
use ton::ton_core::traits::tlb::TLB;
use ton::ton_core::types::TonAddress;
use ton::ton_core::types::tlb_core::{MsgAddressExt, TLBCoins, TLBEitherRef};
use ton::ton_wallet::{
    WALLET_SUBWALLET_ID_DEFAULT, WALLET_SUBWALLET_ID_DEFAULT_TESTNET, WalletVersion,
};

use crate::types::{Boc, BocError};
use crate::{
    Base64Hash, Base64HashError, Network, NonEmptyString, SendAmount, SendBocRequest,
    SendIntentError, SendMessage, SendMessageBody, SendPreviewRequest, SendRequest,
    TonAddressString,
};

use super::crypto::{WalletCryptoError, derive_wallet, derive_wallet_public_state};
use super::send::{FreshSendAccount, PreparedTransfer, SignedMessageKind};

const EXACT_AMOUNT_SEND_MODE: u8 = SEND_MODE_PAY_FEES_SEPARATELY | SEND_MODE_IGNORE_ERRORS;
const ALL_BALANCE_SEND_MODE: u8 = SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS;
#[derive(Debug, thiserror::Error)]
pub(crate) enum TransferError {
    #[error("mnemonic is not valid UTF-8")]
    MnemonicEncoding(#[source] Utf8Error),
    #[error("wallet derivation failed")]
    WalletDerivation(#[source] WalletCryptoError),
    #[error("transfer amount exceeds the TON coin representation")]
    AmountOutOfRange,
    #[error(transparent)]
    InvalidIntent(#[from] SendIntentError),
    #[error("transfer expiration timestamp exceeds the wallet uint32 field")]
    ExpirationOutOfRange,
    #[error("wallet public key does not derive the configured source address")]
    PublicKeyMismatch,
    #[error("a rotated recovery phrase requires an already deployed wallet")]
    RotatedWalletRequiresActiveAccount,
    #[error("internal message construction failed")]
    InternalMessage(#[source] TonCoreError),
    #[error("external message signing failed")]
    ExternalMessage(#[source] TonError),
    #[error("signed message normalization failed")]
    MessageNormalization(#[source] TonCoreError),
    #[error("normalized message hash calculation failed")]
    MessageHash(#[source] TonCoreError),
    #[error("normalized message hash has an invalid size")]
    InvalidMessageHash(#[source] Base64HashError),
    #[error("signed BOC encoding failed")]
    BocEncoding(#[source] TonCoreError),
    #[error("signed BOC validation failed")]
    InvalidBoc(#[source] BocError),
    #[error("prepared BOC is not an incoming external message")]
    PreparedMessageNotExternal,
    #[error("prepared BOC destination does not match the configured wallet")]
    PreparedMessageDestinationMismatch,
}

/// Normalizes a caller-signed external message into the same durable material
/// used by locally signed transfers.
pub(crate) fn prepare_signed_boc(
    record_id: &NonEmptyString,
    source: &TonAddressString,
    request: &SendBocRequest,
) -> Result<PreparedTransfer, TransferError> {
    let _ = u32::try_from(request.valid_until).map_err(|_| TransferError::ExpirationOutOfRange)?;
    let root = TonCell::from_boc(request.signed_boc.as_bytes().to_vec())
        .map_err(TransferError::MessageNormalization)?;
    let normalized =
        Msg::<TonCell>::from_cell(&root).map_err(TransferError::MessageNormalization)?;
    let CommonMsgInfo::ExtIn(info) = &normalized.info else {
        return Err(TransferError::PreparedMessageNotExternal);
    };
    if info.dst != source.as_address().to_msg_address_int() {
        return Err(TransferError::PreparedMessageDestinationMismatch);
    }

    let message_hash_bytes = normalized
        .cell_hash_normalized()
        .map_err(TransferError::MessageHash)?;
    let message_hash = Base64Hash::from_bytes(message_hash_bytes.as_slice())
        .map_err(TransferError::InvalidMessageHash)?;

    Ok(PreparedTransfer {
        operation_id: request.operation_id.clone(),
        record_id: record_id.clone(),
        source: source.clone(),
        kind: SignedMessageKind::External,
        messages: Vec::new(),
        seqno: request.seqno,
        needs_state_init: normalized.state_init().is_some(),
        valid_until: request.valid_until,
        signed_boc: request.signed_boc.clone(),
        message_hash,
    })
}

pub(crate) fn prepare_transfer(
    mnemonic_bytes: &[u8],
    record_id: &NonEmptyString,
    source: &TonAddressString,
    network: Network,
    request: &SendRequest,
    account: &FreshSendAccount,
    valid_until: u64,
) -> Result<PreparedTransfer, TransferError> {
    let mnemonic = std::str::from_utf8(mnemonic_bytes).map_err(TransferError::MnemonicEncoding)?;
    let wallet = derive_wallet(mnemonic, network).map_err(TransferError::WalletDerivation)?;
    if account.needs_state_init() && !wallet.is_pre_rotation() {
        return Err(TransferError::RotatedWalletRequiresActiveAccount);
    }
    let _ = request.intent.exact_value_total_for_external()?;
    let messages = request.intent.messages.clone();
    let (internal, send_modes) = build_internal_messages(&messages)?;

    // Provider and journal timestamps remain u64. Narrow only at the protocol
    // boundary because wallet V5 serializes valid_until as uint32.
    let wallet_valid_until =
        u32::try_from(valid_until).map_err(|_| TransferError::ExpirationOutOfRange)?;

    let external = wallet
        .create_ext_in_msg_with_modes(
            internal,
            send_modes,
            account.seqno,
            wallet_valid_until,
            account.needs_state_init(),
        )
        .map_err(TransferError::ExternalMessage)?;

    let normalized =
        Msg::<TonCell>::from_cell(&external).map_err(TransferError::MessageNormalization)?;
    let message_hash_bytes = normalized
        .cell_hash_normalized()
        .map_err(TransferError::MessageHash)?;
    let message_hash = Base64Hash::from_bytes(message_hash_bytes.as_slice())
        .map_err(TransferError::InvalidMessageHash)?;
    let signed_boc = Boc::try_from(external.to_boc().map_err(TransferError::BocEncoding)?)
        .map_err(TransferError::InvalidBoc)?;

    Ok(PreparedTransfer {
        operation_id: request.operation_id.clone(),
        record_id: record_id.clone(),
        source: source.clone(),
        kind: SignedMessageKind::External,
        messages,
        seqno: account.seqno,
        needs_state_init: account.needs_state_init(),
        valid_until,
        signed_boc,
        message_hash,
    })
}

/// Builds a complete owner-signed internal message without submitting it.
///
/// The returned BOC can be handed to a TON Connect dApp or another relayer
/// client. It contains the wallet destination, signed body, and deployment
/// `StateInit` when fresh account state requires it.
pub(crate) fn prepare_internal_signed_transfer(
    mnemonic_bytes: &[u8],
    record_id: &NonEmptyString,
    source: &TonAddressString,
    network: Network,
    request: &SendRequest,
    account: &FreshSendAccount,
    valid_until: u64,
) -> Result<PreparedTransfer, TransferError> {
    let mnemonic = std::str::from_utf8(mnemonic_bytes).map_err(TransferError::MnemonicEncoding)?;
    let wallet = derive_wallet(mnemonic, network).map_err(TransferError::WalletDerivation)?;
    if account.needs_state_init() && !wallet.is_pre_rotation() {
        return Err(TransferError::RotatedWalletRequiresActiveAccount);
    }
    let _ = request.intent.exact_value_total()?;
    let messages = request.intent.messages.clone();
    let (internal, send_modes) = build_internal_messages(&messages)?;
    let wallet_valid_until =
        u32::try_from(valid_until).map_err(|_| TransferError::ExpirationOutOfRange)?;

    let signed = wallet
        .create_internal_signed_msg_with_modes(
            internal,
            send_modes,
            account.seqno,
            wallet_valid_until,
            account.needs_state_init(),
        )
        .map_err(TransferError::ExternalMessage)?;
    let message =
        Msg::<TonCell>::from_cell(&signed).map_err(TransferError::MessageNormalization)?;
    let message_hash = Base64Hash::from_bytes(
        message
            .cell_hash()
            .map_err(TransferError::MessageHash)?
            .as_slice(),
    )
    .map_err(TransferError::InvalidMessageHash)?;
    let signed_boc = Boc::try_from(signed.to_boc().map_err(TransferError::BocEncoding)?)
        .map_err(TransferError::InvalidBoc)?;

    Ok(PreparedTransfer {
        operation_id: request.operation_id.clone(),
        record_id: record_id.clone(),
        source: source.clone(),
        kind: SignedMessageKind::Internal,
        messages,
        seqno: account.seqno,
        needs_state_init: account.needs_state_init(),
        valid_until,
        signed_boc,
        message_hash,
    })
}

/// Builds both supported delivery forms from one account snapshot and expiry.
///
/// The internal form signs `gasless_request` when given, otherwise `request`.
#[allow(
    clippy::too_many_arguments,
    reason = "both delivery forms must be signed from one explicit account snapshot and expiry"
)]
pub(crate) fn prepare_transfer_pair(
    mnemonic_bytes: &[u8],
    record_id: &NonEmptyString,
    source: &TonAddressString,
    network: Network,
    request: &SendRequest,
    gasless_request: Option<&SendRequest>,
    account: &FreshSendAccount,
    valid_until: u64,
) -> Result<(PreparedTransfer, PreparedTransfer), TransferError> {
    let external = prepare_transfer(
        mnemonic_bytes,
        record_id,
        source,
        network,
        request,
        account,
        valid_until,
    )?;
    let internal = prepare_internal_signed_transfer(
        mnemonic_bytes,
        record_id,
        source,
        network,
        gasless_request.unwrap_or(request),
        account,
        valid_until,
    )?;
    Ok((external, internal))
}

/// Builds a complete wallet transfer with a placeholder signature.
///
/// Toncenter validates the message body and actions with `ignore_chksig=true`.
/// An uninitialized wallet also receives its deterministic `StateInit`, derived
/// from the persisted public key. The mnemonic is never needed for this step.
pub(crate) fn prepare_transfer_emulation(
    source: &TonAddressString,
    public_key: &[u8],
    network: Network,
    request: &SendPreviewRequest,
    account: &FreshSendAccount,
    valid_until: u64,
) -> Result<Boc, TransferError> {
    let _ = request.intent.exact_value_total_for_external()?;
    let (internal, send_modes) = build_internal_messages(&request.intent.messages)?;
    let wallet_id = match network {
        Network::Mainnet => WALLET_SUBWALLET_ID_DEFAULT,
        Network::Testnet => WALLET_SUBWALLET_ID_DEFAULT_TESTNET,
    };

    // Keep the preview path identical to real signing: only wallet message
    // serialization narrows the provider-derived timestamp to uint32.
    let wallet_valid_until =
        u32::try_from(valid_until).map_err(|_| TransferError::ExpirationOutOfRange)?;

    let body = WalletVersion::build_ext_in_body_with_modes(
        WalletVersion::Wallet,
        wallet_valid_until,
        account.seqno,
        wallet_id,
        internal,
        send_modes,
    )
    .map_err(TransferError::ExternalMessage)?;

    // Wallet stores the signature before the request. Zero bytes are deliberate:
    // the Emulate API skips only this cryptographic check and executes everything else.
    let mut signed = TonCell::builder();
    signed
        .write_bits([0_u8; 64], 512)
        .map_err(TransferError::InternalMessage)?;
    signed
        .write_cell(&body)
        .map_err(TransferError::InternalMessage)?;
    let signed = signed.build().map_err(TransferError::InternalMessage)?;
    let info = CommonMsgInfo::ExtIn(CommonMsgInfoExtIn {
        src: MsgAddressExt::NONE,
        dst: source.as_address().to_msg_address_int(),
        import_fee: TLBCoins::ZERO,
    });

    let mut external = Msg::new(info, signed);
    if account.needs_state_init() {
        let (derived_source, state_init) = derive_wallet_public_state(public_key, network)
            .map_err(TransferError::WalletDerivation)?;
        if &derived_source != source.as_address() {
            return Err(TransferError::PublicKeyMismatch);
        }
        external.init = Some(TLBEitherRef::new(state_init));
    }
    let external = external.to_cell().map_err(TransferError::InternalMessage)?;

    Boc::try_from(external.to_boc().map_err(TransferError::BocEncoding)?)
        .map_err(TransferError::InvalidBoc)
}

/// Composes a contract `StateInit` from serialized `code` and `data` cells.
///
/// Each argument must be one single-root BOC. The result holds exactly these
/// two cells, with no split depth, special flag or library, and can be passed
/// as [`SendMessage::state_init`]. The message destination is not derived from
/// it. Returns `None` when an argument or the composed `StateInit` is not a
/// valid single-root BOC.
#[uniffi::export]
#[must_use]
pub fn build_contract_state_init(code: Vec<u8>, data: Vec<u8>) -> Option<Boc> {
    let code = Boc::try_from(code).ok()?;
    let data = Boc::try_from(data).ok()?;
    let code = TonCell::from_boc(code.as_bytes().to_vec()).ok()?;
    let data = TonCell::from_boc(data.as_bytes().to_vec()).ok()?;
    let state_init = StateInit::new(code, data);
    Boc::try_from(state_init.to_boc().ok()?).ok()
}

/// Serializes one ordered message batch and selects each wallet send mode.
fn build_internal_messages(
    send_messages: &[SendMessage],
) -> Result<(Vec<TonCell>, Vec<u8>), TransferError> {
    let mut messages = Vec::with_capacity(send_messages.len());
    let mut modes = Vec::with_capacity(send_messages.len());
    for message in send_messages {
        let (message, mode) = build_internal_message(message)?;
        messages.push(message);
        modes.push(mode);
    }
    Ok((messages, modes))
}

/// Serializes one complete send message and selects its wallet send mode.
fn build_internal_message(send_message: &SendMessage) -> Result<(TonCell, u8), TransferError> {
    let explicit_mode = send_message.explicit_send_mode()?;
    let (amount_nanograms, default_mode) = match &send_message.amount {
        SendAmount::Exact { nanograms } => {
            let amount = nanograms
                .try_to::<u128>()
                .map_err(|_| TransferError::AmountOutOfRange)?;
            (amount, EXACT_AMOUNT_SEND_MODE)
        }
        SendAmount::All => (0, ALL_BALANCE_SEND_MODE),
    };
    let send_mode = explicit_mode.unwrap_or(default_mode);
    let mut info = CommonMsgInfoInt::new(
        send_message.destination.as_address().to_msg_address(),
        TLBCoins::new(amount_nanograms),
    );

    info.bounce = send_message.bounce;

    let body = match &send_message.body {
        SendMessageBody::Empty => TonCell::empty().to_owned(),
        SendMessageBody::Comment { text } => build_comment_body(text)?,
        SendMessageBody::RawPayload { boc } => {
            TonCell::from_boc(boc.as_bytes().to_vec()).map_err(TransferError::InternalMessage)?
        }
    };
    let mut message = Msg::new(info, body);
    if let Some(state_init) = &send_message.state_init {
        let state_init = StateInit::from_boc(state_init.as_bytes().to_vec())
            .map_err(TransferError::InternalMessage)?;
        message.init = Some(TLBEitherRef::new(state_init));
    }
    let message = message.to_cell().map_err(TransferError::InternalMessage)?;

    Ok((message, send_mode))
}

/// Encodes one plaintext comment as zero-opcode TON snake data.
pub(super) fn build_comment_body(comment: &str) -> Result<TonCell, TransferError> {
    let mut body = TonCell::builder();
    body.write_bits([0_u8; 4], 32)
        .map_err(TransferError::InternalMessage)?;
    SnakeData::from(comment)
        .write(&mut body)
        .map_err(TransferError::InternalMessage)?;
    body.build().map_err(TransferError::InternalMessage)
}

/// Derives the configured wallet address from protected mnemonic bytes.
pub(crate) fn derive_source(
    mnemonic_bytes: &[u8],
    network: Network,
) -> Result<TonAddress, TransferError> {
    let mnemonic = std::str::from_utf8(mnemonic_bytes).map_err(TransferError::MnemonicEncoding)?;
    let wallet = derive_wallet(mnemonic, network).map_err(TransferError::WalletDerivation)?;
    Ok(wallet.address.clone())
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use crate::SendModeRefusal::{
        self, CarryAllBalance, CarryInboundValue, DestroyAccount, MissingIgnoreErrors, OutOfRange,
        UndefinedFlag,
    };
    use crate::{SendExpiration, SendIntent};
    use ed25519_dalek::{Signature, VerifyingKey};
    use ton::block_tlb::CommonMsgInfo;
    use ton::ton_core::cell::BoC;
    use ton::ton_core::types::tlb_core::MsgAddress;
    use ton::ton_wallet::WalletExtMsgBody;
    use ton_connect_core::test_boc::REFERENCE_PAST_THE_LAST_CELL;

    use super::*;

    const DESTINATION: &str = "0:2222222222222222222222222222222222222222222222222222222222222222";
    const PRE_ROTATION_MNEMONIC: &str =
        "notice tortoise soup strong gun divide offer process salon siren general carry";
    const ROTATED_MNEMONIC: &str = "notice tortoise soup strong gun divide offer process salon siren general carry clump left year void clutch tool case burden fix income champion lounge";

    #[test]
    fn serialized_internal_message_is_non_bounceable() {
        let destination = TonAddress::from_str(DESTINATION).expect("valid destination");
        let amount = SendAmount::exact("1").expect("valid exact amount");
        let message = send_message(amount, SendMessageBody::Empty, None);
        let (cell, mode) = build_internal_message(&message).expect("internal message");
        let message = Msg::<TonCell>::from_cell(&cell).expect("decode internal message");

        let CommonMsgInfo::Int(info) = message.info else {
            panic!("transfer must contain an internal message");
        };

        assert!(!info.bounce, "the serialized BOC must disable bouncing");
        assert!(!info.bounced, "a new transfer cannot already be bounced");
        assert_eq!(info.dst, destination.to_msg_address());
        assert_eq!(info.value.coins, TLBCoins::new(1));
        assert_eq!(mode, EXACT_AMOUNT_SEND_MODE);
    }

    #[test]
    fn contract_call_can_be_serialized_as_bounceable() {
        let mut message = send_message(
            SendAmount::exact("1").expect("valid exact amount"),
            SendMessageBody::Empty,
            None,
        );
        message.bounce = true;
        let (cell, _) = build_internal_message(&message).expect("internal message");
        let message = Msg::<TonCell>::from_cell(&cell).expect("decode internal message");
        let CommonMsgInfo::Int(info) = message.info else {
            panic!("transfer must contain an internal message");
        };

        assert!(info.bounce);
        assert!(!info.bounced);
    }

    #[test]
    fn exact_zero_builds_a_zero_value_internal_message() {
        let amount = SendAmount::exact("0").expect("zero is canonical");
        let message = send_message(amount, SendMessageBody::Empty, None);
        let (cell, mode) = build_internal_message(&message).expect("internal message");
        let message = Msg::<TonCell>::from_cell(&cell).expect("decode internal message");

        let CommonMsgInfo::Int(info) = message.info else {
            panic!("transfer must contain an internal message");
        };

        assert_eq!(info.value.coins, TLBCoins::ZERO);
        assert_eq!(mode, EXACT_AMOUNT_SEND_MODE);
    }

    #[test]
    fn all_balance_transfer_uses_mode_130_and_zero_placeholder_value() {
        let message = send_message(SendAmount::All, SendMessageBody::Empty, None);
        let (cell, mode) = build_internal_message(&message).expect("internal message");
        let message = Msg::<TonCell>::from_cell(&cell).expect("decode internal message");

        let CommonMsgInfo::Int(info) = message.info else {
            panic!("transfer must contain an internal message");
        };

        assert_eq!(mode, ALL_BALANCE_SEND_MODE);
        assert_eq!(info.value.coins, TLBCoins::ZERO);
    }

    #[test]
    fn plaintext_comment_is_utf8_snake_data_after_the_zero_opcode() {
        let comment = "Привет, TON! ".repeat(20);
        let amount = SendAmount::exact("1").expect("valid exact amount");
        let message = send_message(
            amount,
            SendMessageBody::Comment {
                text: comment.clone(),
            },
            None,
        );
        let (cell, _) = build_internal_message(&message).expect("commented internal message");
        let message = Msg::<TonCell>::from_cell(&cell).expect("decode internal message");
        let mut parser = message.body.parser();

        assert_eq!(parser.read_num::<u32>(32).expect("comment opcode"), 0);
        let snake = SnakeData::read(&mut parser).expect("comment snake data");
        assert_eq!(snake.as_slice(), comment.as_bytes());
        assert!(
            !message.body.refs().is_empty(),
            "a long comment must continue in a child cell"
        );
    }

    #[test]
    fn empty_comment_is_distinct_from_no_comment() {
        let amount = SendAmount::exact("1").expect("valid exact amount");
        let without_comment = send_message(amount.clone(), SendMessageBody::Empty, None);
        let with_empty_comment = send_message(
            amount,
            SendMessageBody::Comment {
                text: String::new(),
            },
            None,
        );
        let (without_comment, _) =
            build_internal_message(&without_comment).expect("internal message without comment");
        let (with_empty_comment, _) = build_internal_message(&with_empty_comment)
            .expect("internal message with empty comment");
        let without_comment =
            Msg::<TonCell>::from_cell(&without_comment).expect("decode internal message");
        let with_empty_comment =
            Msg::<TonCell>::from_cell(&with_empty_comment).expect("decode internal message");

        assert_eq!(without_comment.body.data_len_bits(), 0);
        assert_eq!(with_empty_comment.body.data_len_bits(), 32);
    }

    #[test]
    fn caller_built_payload_is_preserved_as_the_internal_message_body() {
        let amount = SendAmount::exact("1").expect("valid exact amount");
        let mut payload = TonCell::builder();
        payload
            .write_num(&0x1234_5678_u32, 32)
            .expect("payload opcode fits");
        let payload = payload.build().expect("payload cell builds");
        let payload_boc = Boc::try_from(payload.to_boc().expect("payload BOC encodes"))
            .expect("payload BOC validates");

        let send_message = send_message(
            amount,
            SendMessageBody::RawPayload { boc: payload_boc },
            None,
        );
        let (cell, _) = build_internal_message(&send_message).expect("payload internal message");
        let message = Msg::<TonCell>::from_cell(&cell).expect("decode internal message");

        assert_eq!(&*message.body, &payload);
    }

    #[test]
    fn caller_built_state_init_is_attached_to_the_internal_message() {
        let amount = SendAmount::exact("1").expect("valid exact amount");
        let state_init = StateInit::new(TonCell::empty().clone(), TonCell::empty().clone());
        let state_init_boc = Boc::try_from(state_init.to_boc().expect("StateInit BOC encodes"))
            .expect("StateInit BOC validates");

        let send_message = send_message(amount, SendMessageBody::Empty, Some(state_init_boc));
        let (cell, _) = build_internal_message(&send_message).expect("deploy internal message");
        let message = Msg::<TonCell>::from_cell(&cell).expect("decode internal message");
        let attached = message.init.expect("StateInit must be attached");

        assert_eq!(&*attached, &state_init);
    }

    #[test]
    fn undeployed_preview_rejects_a_public_key_for_another_source() {
        let (source, _) = derive_wallet_public_state(&[1_u8; 32], Network::Testnet)
            .expect("source public key must derive");
        let source = TonAddressString::from_address(&source, Network::Testnet);
        let request = SendPreviewRequest {
            intent: SendIntent {
                expiration: SendExpiration::EngineDefault,
                messages: vec![send_message(
                    SendAmount::exact("1").expect("valid exact amount"),
                    SendMessageBody::Empty,
                    None,
                )],
            },
            estimate_shortfall: false,
        };
        let account = FreshSendAccount {
            status: crate::AccountStatus::Uninitialized,
            seqno: 0,
        };

        assert!(matches!(
            prepare_transfer_emulation(
                &source,
                &[2_u8; 32],
                Network::Testnet,
                &request,
                &account,
                1,
            ),
            Err(TransferError::PublicKeyMismatch)
        ));
    }

    #[test]
    fn preview_emulation_preserves_payload_and_state_init() {
        let public_key = [1_u8; 32];
        let (source, _) = derive_wallet_public_state(&public_key, Network::Testnet)
            .expect("source public key must derive");
        let source = TonAddressString::from_address(&source, Network::Testnet);
        let amount = SendAmount::exact("1").expect("valid exact amount");
        let account = FreshSendAccount {
            status: crate::AccountStatus::Active,
            seqno: 7,
        };

        let plain = SendPreviewRequest {
            intent: SendIntent {
                expiration: SendExpiration::EngineDefault,
                messages: vec![send_message(amount, SendMessageBody::Empty, None)],
            },
            estimate_shortfall: false,
        };
        let mut payload = TonCell::builder();
        payload
            .write_num(&0x1234_5678_u32, 32)
            .expect("payload opcode fits");
        let payload = Boc::try_from(
            payload
                .build()
                .expect("payload cell builds")
                .to_boc()
                .expect("payload BOC encodes"),
        )
        .expect("payload BOC validates");
        let state_init = StateInit::new(TonCell::empty().clone(), TonCell::empty().clone());
        let state_init = Boc::try_from(state_init.to_boc().expect("StateInit BOC encodes"))
            .expect("StateInit BOC validates");
        let with_payload = SendPreviewRequest {
            intent: SendIntent {
                messages: vec![SendMessage {
                    body: SendMessageBody::RawPayload { boc: payload },
                    ..plain.intent.messages[0].clone()
                }],
                ..plain.intent.clone()
            },
            estimate_shortfall: false,
        };
        let with_state_init = SendPreviewRequest {
            intent: SendIntent {
                messages: vec![SendMessage {
                    state_init: Some(state_init),
                    ..plain.intent.messages[0].clone()
                }],
                ..plain.intent.clone()
            },
            estimate_shortfall: false,
        };

        let emulate = |request: &SendPreviewRequest| {
            prepare_transfer_emulation(
                &source,
                &public_key,
                Network::Testnet,
                request,
                &account,
                1_900_000_000,
            )
            .expect("preview message builds")
        };
        let plain_boc = emulate(&plain);

        assert_ne!(emulate(&with_payload), plain_boc);
        assert_ne!(emulate(&with_state_init), plain_boc);
    }

    #[test]
    fn internal_signing_preserves_the_ordered_batch_and_deployment_state() {
        let source = derive_source(PRE_ROTATION_MNEMONIC.as_bytes(), Network::Testnet)
            .expect("fixture mnemonic derives a wallet");
        let source = TonAddressString::from_address(&source, Network::Testnet);
        let request = SendRequest {
            operation_id: NonEmptyString::try_from("sign-message-operation")
                .expect("operation id is valid"),
            force: false,
            intent: SendIntent {
                expiration: SendExpiration::Exact {
                    unix_timestamp: 1_900_000_000,
                },
                messages: vec![
                    send_message(
                        SendAmount::exact("1").expect("amount is valid"),
                        SendMessageBody::Empty,
                        None,
                    ),
                    send_message(
                        SendAmount::exact("2").expect("amount is valid"),
                        SendMessageBody::Empty,
                        None,
                    ),
                ],
            },
        };
        let account = FreshSendAccount {
            status: crate::AccountStatus::Uninitialized,
            seqno: 0,
        };

        let prepared = prepare_internal_signed_transfer(
            PRE_ROTATION_MNEMONIC.as_bytes(),
            &NonEmptyString::try_from("record").expect("record id is valid"),
            &source,
            Network::Testnet,
            &request,
            &account,
            1_900_000_000,
        )
        .expect("internal signed message builds");
        let outer = Msg::<TonCell>::from_boc(prepared.signed_boc.as_bytes().to_vec())
            .expect("signed BOC decodes as a message");
        let CommonMsgInfo::Int(info) = &outer.info else {
            panic!("signed message must use an internal envelope");
        };
        assert_eq!(info.src, MsgAddress::NONE);
        assert_eq!(info.dst, source.as_address().to_msg_address());
        assert_eq!(info.value.coins, TLBCoins::ZERO);
        assert!(!info.bounce);
        assert!(outer.init.is_some());

        let (body, signature) =
            ton::ton_wallet::WalletInternalSignedBody::read_signed(&mut outer.body.value.parser())
                .expect("signed body decodes");
        assert_eq!(body.valid_until, 1_900_000_000);
        assert_eq!(body.msg_seqno, 0);
        assert_eq!(body.msgs_modes, vec![EXACT_AMOUNT_SEND_MODE; 2]);
        assert_eq!(body.msgs.len(), 2);
        assert_eq!(signature.len(), 64);

        let values = body
            .msgs
            .iter()
            .map(|cell| {
                Msg::<TonCell>::from_cell(cell)
                    .expect("action message decodes")
                    .info
                    .as_int()
                    .expect("action is internal")
                    .value
                    .coins
                    .to_u128()
            })
            .collect::<Vec<_>>();
        assert_eq!(values, vec![1, 2]);
    }

    #[test]
    fn transfer_pair_uses_one_seqno_and_expiration_for_both_delivery_forms() {
        let source = derive_source(PRE_ROTATION_MNEMONIC.as_bytes(), Network::Testnet)
            .expect("fixture mnemonic derives a wallet");
        let source = TonAddressString::from_address(&source, Network::Testnet);
        let request = single_message_request("paired-transfer");
        let account = FreshSendAccount {
            status: crate::AccountStatus::Active,
            seqno: 7,
        };
        let valid_until = 1_900_000_000;

        let (external, internal) = prepare_transfer_pair(
            PRE_ROTATION_MNEMONIC.as_bytes(),
            &NonEmptyString::try_from("record").expect("record id is valid"),
            &source,
            Network::Testnet,
            &request,
            None,
            &account,
            valid_until,
        )
        .expect("both delivery forms build");

        assert_eq!(external.seqno, account.seqno);
        assert_eq!(internal.seqno, account.seqno);
        assert_eq!(external.valid_until, valid_until);
        assert_eq!(internal.valid_until, valid_until);
        assert_ne!(external.signed_boc, internal.signed_boc);

        let external_message = Msg::<TonCell>::from_boc(external.signed_boc.as_bytes().to_vec())
            .expect("external BOC decodes");
        assert!(matches!(external_message.info, CommonMsgInfo::ExtIn(_)));
        let (external_body, _) =
            WalletExtMsgBody::read_signed(&mut external_message.body.value.parser())
                .expect("external signed body decodes");

        let internal_message = Msg::<TonCell>::from_boc(internal.signed_boc.as_bytes().to_vec())
            .expect("internal BOC decodes");
        assert!(matches!(internal_message.info, CommonMsgInfo::Int(_)));
        let (internal_body, _) = ton::ton_wallet::WalletInternalSignedBody::read_signed(
            &mut internal_message.body.value.parser(),
        )
        .expect("internal signed body decodes");

        assert_eq!(external_body.msg_seqno, internal_body.msg_seqno);
        assert_eq!(external_body.valid_until, internal_body.valid_until);
        assert_eq!(external_body.msg_seqno, account.seqno);
        assert_eq!(external_body.valid_until, valid_until as u32);
    }

    /// Signed BOCs captured from the serializer before explicit send modes existed.
    ///
    /// Order: exact raw-payload message with a ready `StateInit` as the external
    /// and internal form, whole-balance message as the external and internal
    /// form, then the exact message's external emulation. Never regenerate them.
    const LEGACY_GOLDEN_BOCS: [&str; 5] = [
        "te6ccgEBBgEAvQABRYgAZ4xQk4U3opHAuJR05zBkP9ox03AUWUCLZzGptmq5eCIMAQGiCvtOSMqMAgxnDujt/c+fM8zATFlTerh+iSFerml8ldYgCNHYA6LNjf7Ct+nfKZkqXgt4ZIBKw53oUfnuOua2AmOJbnV//3/9cT+zAAAAAAcDAgNpYgARERERERERERERERERERERERERERERERERERERERERESHc1lAIAAAAAAAAAAAAAAAAAjYDBAUAAhEAAioAAmM=",
        "te6ccgEBBgEAygABYEIAGeMUJOFN6KRwLiUdOcwZD/aMdNwFFlAi2cxqbZquXgiAAAAAAAAAAAAAAAAAAQEBojB1jdYxO0+m+mGITmCv5bE7jjCTsWvGeuU0LGm8iScNSj5aL6frtw+DxtLAx2QxD8XEi8mEXDbQaCthWNqiEQZjiW50f/9//XE/swAAAAAHAwIDaWIAEREREREREREREREREREREREREREREREREREREREREREh3NZQCAAAAAAAAAAAAAAAAAI2AwQFAAIRAAIqAAJj",
        "te6ccgEBBAEArwABRYgAZ4xQk4U3opHAuJR05zBkP9ox03AUWUCLZzGptmq5eCIMAQGiMa8/Kfv0j6JLKUejvwMMYoVGIWkqnsZrQ7GEdRVHDtWRU+s6Pf+HQGToRuNv50Di7zhA0Ez14WX0+07SPeQpDmOJbnV//3/9cT+zAAAAAAeCAgFgQgAREREREREREREREREREREREREREREREREREREREREREQAAAAAAAAAAAAAAAAABAwAA",
        "te6ccgEBBAEAvAABYEIAGeMUJOFN6KRwLiUdOcwZD/aMdNwFFlAi2cxqbZquXgiAAAAAAAAAAAAAAAAAAQEBouE4y1xwwelg6AoN/TMPXavLO/no5qumOZpmFoCCXY79rAEGDE+pyiErxmU/bX/E4A/hgUUYyVDFWc25PfHrDg1jiW50f/9//XE/swAAAAAHggIBYEIAEREREREREREREREREREREREREREREREREREREREREREAAAAAAAAAAAAAAAAAAQMAAA==",
        "te6ccgEBBgEAvQABRYgAZ4xQk4U3opHAuJR05zBkP9ox03AUWUCLZzGptmq5eCIMAQGiAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGOJbnV//3/9cT+zAAAAAAcDAgNpYgARERERERERERERERERERERERERERERERERERERERERESHc1lAIAAAAAAAAAAAAAAAAAjYDBAUAAhEAAioAAmM=",
    ];

    #[test]
    fn mode_less_messages_keep_their_legacy_signed_bocs() {
        let wallet = derive_wallet(PRE_ROTATION_MNEMONIC, Network::Testnet)
            .expect("fixture mnemonic derives a wallet");
        let public_key = wallet.key_pair.public_key;
        let source = TonAddressString::from_address(&wallet.address, Network::Testnet);
        let record_id = NonEmptyString::try_from("record").expect("record id is valid");
        let account = FreshSendAccount {
            status: crate::AccountStatus::Active,
            seqno: 7,
        };
        let valid_until = 1_900_000_000;
        let one_byte_boc = |value: u8| {
            let mut cell = TonCell::builder();
            cell.write_num(&value, 8).expect("one byte fits");
            let cell = cell.build().expect("cell builds");
            Boc::try_from(cell.to_boc().expect("cell BOC encodes")).expect("cell BOC validates")
        };
        let state_init = StateInit::new(
            TonCell::from_boc(one_byte_boc(17).as_bytes().to_vec()).expect("code decodes"),
            TonCell::from_boc(one_byte_boc(42).as_bytes().to_vec()).expect("data decodes"),
        );
        let state_init = Boc::try_from(state_init.to_boc().expect("StateInit BOC encodes"))
            .expect("StateInit BOC validates");
        let mut exact = send_message(
            SendAmount::exact("1000000001").expect("valid exact amount"),
            SendMessageBody::RawPayload {
                boc: one_byte_boc(99),
            },
            Some(state_init),
        );
        exact.bounce = true;
        let whole_balance = send_message(SendAmount::All, SendMessageBody::Empty, None);
        let request = |message: SendMessage| SendRequest {
            operation_id: NonEmptyString::try_from("golden").expect("operation id is valid"),
            force: false,
            intent: SendIntent {
                expiration: SendExpiration::Exact {
                    unix_timestamp: valid_until,
                },
                messages: vec![message],
            },
        };
        let sign = |request: &SendRequest| {
            let external = prepare_transfer(
                PRE_ROTATION_MNEMONIC.as_bytes(),
                &record_id,
                &source,
                Network::Testnet,
                request,
                &account,
                valid_until,
            )
            .expect("external form signs");
            let internal = prepare_internal_signed_transfer(
                PRE_ROTATION_MNEMONIC.as_bytes(),
                &record_id,
                &source,
                Network::Testnet,
                request,
                &account,
                valid_until,
            )
            .expect("internal form signs");
            (
                external.signed_boc.to_base64(),
                internal.signed_boc.to_base64(),
            )
        };

        let (exact_external, exact_internal) = sign(&request(exact.clone()));
        let (all_external, all_internal) = sign(&request(whole_balance));
        let exact_emulation = prepare_transfer_emulation(
            &source,
            &public_key,
            Network::Testnet,
            &SendPreviewRequest {
                intent: request(exact).intent,
                estimate_shortfall: false,
            },
            &account,
            valid_until,
        )
        .expect("external emulation builds")
        .to_base64();

        assert_eq!(
            [
                exact_external,
                exact_internal,
                all_external,
                all_internal,
                exact_emulation,
            ],
            LEGACY_GOLDEN_BOCS
        );
    }

    /// Explicit modes given to the real signers, with the refusal expected for
    /// an external and for an internal request; `None` means it is signed.
    const SIGNING_MODE_CASES: [(i32, Option<SendModeRefusal>, Option<SendModeRefusal>); 16] = [
        (-1, Some(OutOfRange), Some(OutOfRange)),
        (0, Some(MissingIgnoreErrors), None),
        (1, Some(MissingIgnoreErrors), None),
        (2, None, None),
        (3, None, None),
        (4, Some(UndefinedFlag), Some(UndefinedFlag)),
        (8, Some(UndefinedFlag), Some(UndefinedFlag)),
        (16, Some(MissingIgnoreErrors), None),
        (17, Some(MissingIgnoreErrors), None),
        (18, None, None),
        (19, None, None),
        (32, Some(DestroyAccount), Some(DestroyAccount)),
        (64, Some(CarryInboundValue), Some(CarryInboundValue)),
        (128, Some(CarryAllBalance), Some(CarryAllBalance)),
        (130, Some(CarryAllBalance), Some(CarryAllBalance)),
        (256, Some(OutOfRange), Some(OutOfRange)),
    ];

    /// Signs each accepted explicit mode exactly and names each refused one.
    #[test]
    fn explicit_send_modes_are_signed_exactly_or_refused_by_name_in_each_form() {
        let fixture = SigningFixture::new();
        let mut external_modes = Vec::new();
        let mut internal_modes = Vec::new();
        let mut pair_modes = Vec::new();

        for (mode, external_refusal, internal_refusal) in SIGNING_MODE_CASES {
            let served = [Served::call(Some(mode))];
            let request = served_request(&served);

            let external = refusal(fixture.external(&request)).map(|prepared| {
                fixture.signed_modes(&prepared.signed_boc, Delivery::External, &served)
            });
            assert_eq!(
                external,
                expected_signing(mode, external_refusal),
                "external form, mode {mode}"
            );
            let internal = refusal(fixture.internal(&request)).map(|prepared| {
                fixture.signed_modes(&prepared.signed_boc, Delivery::Internal, &served)
            });
            assert_eq!(
                internal,
                expected_signing(mode, internal_refusal),
                "internal form, mode {mode}"
            );
            // The pair always builds an external BOC as well, so it follows the external rule.
            let pair = refusal(fixture.pair(&request)).map(|(external, internal)| {
                let modes = fixture.signed_modes(&external.signed_boc, Delivery::External, &served);
                assert_eq!(
                    fixture.signed_modes(&internal.signed_boc, Delivery::Internal, &served),
                    modes
                );
                modes
            });
            assert_eq!(
                pair,
                expected_signing(mode, external_refusal),
                "pair, mode {mode}"
            );

            for (outcome, accepted) in [
                (external.is_ok(), &mut external_modes),
                (internal.is_ok(), &mut internal_modes),
                (pair.is_ok(), &mut pair_modes),
            ] {
                if outcome {
                    accepted.push(mode);
                }
            }
        }

        assert_eq!(external_modes, [2, 3, 18, 19]);
        assert_eq!(internal_modes, [0, 1, 2, 3, 16, 17, 18, 19]);
        assert_eq!(pair_modes, [2, 3, 18, 19]);
    }

    /// Signs an explicit mode 3 byte-for-byte like a message without a mode.
    #[test]
    fn explicit_mode_three_signs_the_same_bytes_as_no_mode() {
        let fixture = SigningFixture::new();
        let mode_less = [Served::call(None)];
        let mode_less_request = served_request(&mode_less);
        let explicit_request = served_request(&[Served::call(Some(3))]);

        let external = fixture
            .external(&mode_less_request)
            .expect("mode-less external request signs");
        let internal = fixture
            .internal(&mode_less_request)
            .expect("mode-less internal request signs");

        assert_eq!(
            fixture
                .external(&explicit_request)
                .expect("explicit external request signs")
                .signed_boc,
            external.signed_boc
        );
        assert_eq!(
            fixture
                .internal(&explicit_request)
                .expect("explicit internal request signs")
                .signed_boc,
            internal.signed_boc
        );
        assert_eq!(
            fixture
                .emulation(&explicit_request)
                .expect("explicit request emulates"),
            fixture
                .emulation(&mode_less_request)
                .expect("mode-less request emulates")
        );
        assert_eq!(
            fixture.signed_modes(&external.signed_boc, Delivery::External, &mode_less),
            [3]
        );
        assert_eq!(
            fixture.signed_modes(&internal.signed_boc, Delivery::Internal, &mode_less),
            [3]
        );
    }

    /// Keeps each action's own mode and served fields in batch order.
    #[test]
    fn ordered_batches_carry_each_message_mode_in_both_forms() {
        let fixture = SigningFixture::new();
        let mixed = [
            Served::new(DESTINATION, 1_000, false, 0x0000_0001, None),
            Served::new(OTHER_DESTINATION, 2_000, true, 0x0000_0002, Some(2)),
            Served::new(THIRD_DESTINATION, 3_000, false, 0x0000_0003, Some(19)),
        ];
        let request = served_request(&mixed);

        let (external, internal) = fixture
            .pair(&request)
            .expect("mixed batch signs in both forms");
        assert_eq!(
            fixture.signed_modes(&external.signed_boc, Delivery::External, &mixed),
            [3, 2, 19]
        );
        assert_eq!(
            fixture.signed_modes(&internal.signed_boc, Delivery::Internal, &mixed),
            [3, 2, 19]
        );
        let preview = fixture.emulation(&request).expect("mixed batch emulates");
        assert_eq!(
            fixture.signed_modes(&preview, Delivery::External, &mixed),
            [3, 2, 19]
        );

        // Four actions span two message-array chunks of the bulk request.
        let internal_only = [
            Served::new(DESTINATION, 4_000, true, 0x0000_0004, Some(0)),
            Served::new(OTHER_DESTINATION, 5_000, false, 0x0000_0005, Some(1)),
            Served::new(THIRD_DESTINATION, 6_000, true, 0x0000_0006, Some(16)),
            Served::new(DESTINATION, 7_000, false, 0x0000_0007, Some(17)),
        ];
        let request = served_request(&internal_only);

        let internal = fixture
            .internal(&request)
            .expect("internal-only modes sign as an internal request");
        assert_eq!(
            fixture.signed_modes(&internal.signed_boc, Delivery::Internal, &internal_only),
            [0, 1, 16, 17]
        );
        let first_without_ignore_errors = Some(SendIntentError::UnsupportedSendMode {
            mode: 0,
            reason: MissingIgnoreErrors,
        });
        assert_eq!(
            refusal(fixture.external(&request)).err(),
            first_without_ignore_errors
        );
        assert_eq!(
            refusal(fixture.pair(&request)).err(),
            first_without_ignore_errors
        );
        assert_eq!(
            refusal(fixture.emulation(&request)).err(),
            first_without_ignore_errors
        );
    }

    /// Refuses a whole batch when only its second message names a refused mode.
    #[test]
    fn a_refused_second_message_refuses_the_batch_in_every_form() {
        let fixture = SigningFixture::new();
        let request = served_request(&[
            Served::call(Some(3)),
            Served::new(OTHER_DESTINATION, 2_000, false, 0x0000_0002, Some(64)),
        ]);
        let carries_inbound_value = Some(SendIntentError::UnsupportedSendMode {
            mode: 64,
            reason: CarryInboundValue,
        });
        assert_eq!(
            refusal(fixture.external(&request)).err(),
            carries_inbound_value
        );
        assert_eq!(
            refusal(fixture.internal(&request)).err(),
            carries_inbound_value
        );
        assert_eq!(refusal(fixture.pair(&request)).err(), carries_inbound_value);
        assert_eq!(
            refusal(fixture.emulation(&request)).err(),
            carries_inbound_value
        );

        let internal_only_second = [
            Served::call(Some(2)),
            Served::new(OTHER_DESTINATION, 2_000, false, 0x0000_0002, Some(17)),
        ];
        let request = served_request(&internal_only_second);
        let lacks_ignore_errors = Some(SendIntentError::UnsupportedSendMode {
            mode: 17,
            reason: MissingIgnoreErrors,
        });
        assert_eq!(
            refusal(fixture.external(&request)).err(),
            lacks_ignore_errors
        );
        assert_eq!(refusal(fixture.pair(&request)).err(), lacks_ignore_errors);
        assert_eq!(
            refusal(fixture.emulation(&request)).err(),
            lacks_ignore_errors
        );
        let internal = fixture
            .internal(&request)
            .expect("an internal request accepts mode 17");
        assert_eq!(
            fixture.signed_modes(
                &internal.signed_boc,
                Delivery::Internal,
                &internal_only_second
            ),
            [2, 17]
        );
    }

    /// Emulates each accepted external mode exactly and names every other value.
    #[test]
    fn external_emulation_carries_accepted_modes_and_refuses_every_other_value() {
        let fixture = SigningFixture::new();
        let mut emulated = Vec::new();

        for mode in (-1..=256).chain([i32::MIN, 1024, i32::MAX]) {
            let served = [Served::call(Some(mode))];
            match refusal(fixture.emulation(&served_request(&served))) {
                Ok(preview) => {
                    assert_eq!(
                        fixture.signed_modes(&preview, Delivery::External, &served),
                        [mode]
                    );
                    emulated.push(mode);
                }
                Err(error) => {
                    let SendIntentError::UnsupportedSendMode { mode: refused, .. } = error else {
                        panic!("mode {mode}: unexpected refusal {error:?}");
                    };
                    assert_eq!(refused, mode);
                }
            }
        }

        assert_eq!(emulated, [2, 3, 18, 19]);
    }

    /// Composes a `StateInit` cell holding exactly the served code and data.
    #[test]
    fn contract_state_init_holds_exactly_the_served_code_and_data_cells() {
        let (code, data) = served_contract_cells();
        let state_init = build_contract_state_init(
            code.to_boc().expect("code BOC encodes"),
            data.to_boc().expect("data BOC encodes"),
        )
        .expect("valid code and data compose");

        let root = TonCell::from_boc(state_init.as_bytes().to_vec()).expect("helper BOC parses");
        assert_eq!(root.data_len_bits(), 5);
        assert_eq!(root.refs().len(), 2);
        let mut parser = root.parser();
        let flags = (0..5)
            .map(|_| parser.read_bit().expect("flag bit"))
            .collect::<Vec<_>>();
        // No split depth, no special flags, code present, data present, no library.
        assert_eq!(flags, [false, false, true, true, false]);
        assert_eq!(parser.read_next_ref().expect("code reference"), &code);
        assert_eq!(parser.read_next_ref().expect("data reference"), &data);
        parser
            .ensure_empty()
            .expect("nothing follows the code and data references");
        assert_eq!(root.refs()[0].refs().len(), 2, "code keeps its children");
    }

    /// Signs the composed deployment to the served destination in both forms.
    #[test]
    fn contract_state_init_is_signed_with_the_served_destination_in_both_forms() {
        let fixture = SigningFixture::new();
        let (code, data) = served_contract_cells();
        let state_init = build_contract_state_init(
            code.to_boc().expect("code BOC encodes"),
            data.to_boc().expect("data BOC encodes"),
        )
        .expect("valid code and data compose");
        let state_init_root =
            TonCell::from_boc(state_init.as_bytes().to_vec()).expect("helper BOC parses");
        let derived = TonAddress::new(
            0,
            state_init_root
                .hash()
                .expect("StateInit cell hashes")
                .clone(),
        );
        assert_ne!(
            TonAddress::from_str(ESCROW_DESTINATION).expect("served destination parses"),
            derived,
            "the served destination must differ from the hash-derived one"
        );
        let served = Served {
            state_init: Some(state_init),
            ..Served::new(
                ESCROW_DESTINATION,
                1_234_567_891,
                true,
                0x7362_d09c,
                Some(18),
            )
        };

        let (external, internal) = fixture
            .pair(&served_request(std::slice::from_ref(&served)))
            .expect("the deployment signs in both forms");

        for (boc, delivery) in [
            (&external.signed_boc, Delivery::External),
            (&internal.signed_boc, Delivery::Internal),
        ] {
            let actions = decode_wallet_actions(boc, &fixture.source, delivery);
            let [(mode, action)] = actions.as_slice() else {
                panic!("{delivery:?} form must carry exactly one action");
            };
            assert_eq!(*mode, 18, "{delivery:?}");
            served.assert_carried_by(action);

            let init = &action
                .init
                .as_ref()
                .expect("the action carries the StateInit")
                .value;
            assert_eq!(init.split_depth, None, "{delivery:?}");
            assert_eq!(init.tick_tock, None, "{delivery:?}");
            assert_eq!(init.code.as_deref(), Some(&code), "{delivery:?}");
            assert_eq!(init.data.as_deref(), Some(&data), "{delivery:?}");
            assert!(init.library.is_empty(), "{delivery:?}");
            assert_eq!(
                init.to_cell().expect("attached StateInit serializes"),
                state_init_root,
                "{delivery:?}"
            );
        }
    }

    /// Refuses an empty, malformed or multi-root BOC in either argument.
    #[test]
    fn contract_state_init_refuses_an_invalid_code_or_data_argument() {
        let (code, data) = served_contract_cells();
        let two_roots = BoC::from_roots([code.clone(), TonCell::empty().clone()])
            .to_bytes(false)
            .expect("two-root BOC encodes");
        let code = code.to_boc().expect("code BOC encodes");
        let data = data.to_boc().expect("data BOC encodes");
        let invalid = [
            ("empty", Vec::new()),
            ("not a BOC", b"not a boc".to_vec()),
            ("truncated", code[..code.len() - 1].to_vec()),
            (
                "reference past the last cell",
                REFERENCE_PAST_THE_LAST_CELL.to_vec(),
            ),
            ("two roots", two_roots),
        ];

        assert!(build_contract_state_init(code.clone(), data.clone()).is_some());
        for (name, bytes) in invalid {
            assert!(
                build_contract_state_init(bytes.clone(), data.clone()).is_none(),
                "code: {name}"
            );
            assert!(
                build_contract_state_init(code.clone(), bytes).is_none(),
                "data: {name}"
            );
        }
    }

    #[test]
    fn rotated_wallet_requests_use_the_signing_key_and_anchor_address() {
        let source = derive_source(ROTATED_MNEMONIC.as_bytes(), Network::Testnet)
            .expect("rotated mnemonic derives its anchor wallet");
        let source = TonAddressString::from_address(&source, Network::Testnet);
        let request = single_message_request("rotated-signing");
        let account = FreshSendAccount {
            status: crate::AccountStatus::Active,
            seqno: 7,
        };
        let record_id = NonEmptyString::try_from("record").expect("record id is valid");

        let external = prepare_transfer(
            ROTATED_MNEMONIC.as_bytes(),
            &record_id,
            &source,
            Network::Testnet,
            &request,
            &account,
            1_900_000_000,
        )
        .expect("external request builds");
        let external = Msg::<TonCell>::from_boc(external.signed_boc.as_bytes().to_vec())
            .expect("external request decodes");
        let CommonMsgInfo::ExtIn(info) = &external.info else {
            panic!("request must use an external envelope");
        };
        assert_eq!(info.dst, source.as_address().to_msg_address_int());
        assert!(external.init.is_none());
        let (body, signature) = WalletExtMsgBody::read_signed(&mut external.body.value.parser())
            .expect("external signed body decodes");
        assert_signed_by_signing_not_anchor(
            ROTATED_MNEMONIC,
            &body.to_cell().expect("external body serializes"),
            &signature,
        );

        let internal = prepare_internal_signed_transfer(
            ROTATED_MNEMONIC.as_bytes(),
            &record_id,
            &source,
            Network::Testnet,
            &request,
            &account,
            1_900_000_000,
        )
        .expect("internal request builds");
        let internal = Msg::<TonCell>::from_boc(internal.signed_boc.as_bytes().to_vec())
            .expect("internal request decodes");
        let CommonMsgInfo::Int(info) = &internal.info else {
            panic!("request must use an internal envelope");
        };
        assert_eq!(info.dst, source.as_address().to_msg_address());
        assert!(internal.init.is_none());
        let (body, signature) = ton::ton_wallet::WalletInternalSignedBody::read_signed(
            &mut internal.body.value.parser(),
        )
        .expect("internal signed body decodes");
        assert_signed_by_signing_not_anchor(
            ROTATED_MNEMONIC,
            &body.to_cell().expect("internal body serializes"),
            &signature,
        );
    }

    #[test]
    fn rotated_wallet_cannot_be_deployed_from_a_post_rotation_phrase() {
        let source = derive_source(ROTATED_MNEMONIC.as_bytes(), Network::Testnet)
            .expect("rotated mnemonic derives its anchor wallet");
        let source = TonAddressString::from_address(&source, Network::Testnet);
        let request = single_message_request("rotated-deployment");
        let account = FreshSendAccount {
            status: crate::AccountStatus::Uninitialized,
            seqno: 0,
        };
        let record_id = NonEmptyString::try_from("record").expect("record id is valid");

        assert!(matches!(
            prepare_transfer(
                ROTATED_MNEMONIC.as_bytes(),
                &record_id,
                &source,
                Network::Testnet,
                &request,
                &account,
                1_900_000_000,
            ),
            Err(TransferError::RotatedWalletRequiresActiveAccount)
        ));
        assert!(matches!(
            prepare_internal_signed_transfer(
                ROTATED_MNEMONIC.as_bytes(),
                &record_id,
                &source,
                Network::Testnet,
                &request,
                &account,
                1_900_000_000,
            ),
            Err(TransferError::RotatedWalletRequiresActiveAccount)
        ));
    }

    fn assert_signed_by_signing_not_anchor(mnemonic: &str, body: &TonCell, signature: &[u8]) {
        let wallet = derive_wallet(mnemonic, Network::Testnet).expect("wallet derives");
        let hash = body.cell_hash().expect("request body hashes");
        let signature = Signature::from_slice(signature).expect("signature has 64 bytes");
        let signing = VerifyingKey::from_bytes(&wallet.signing_public_key())
            .expect("signing public key is valid");
        let anchor = VerifyingKey::from_bytes(&wallet.key_pair.public_key)
            .expect("anchor public key is valid");

        signing
            .verify_strict(hash.as_slice(), &signature)
            .expect("signing key must verify the request");
        assert!(
            anchor.verify_strict(hash.as_slice(), &signature).is_err(),
            "the distinct anchor key must not verify a post-rotation request"
        );
    }

    fn single_message_request(operation_id: &str) -> SendRequest {
        SendRequest {
            operation_id: NonEmptyString::try_from(operation_id).expect("operation id is valid"),
            force: false,
            intent: SendIntent {
                expiration: SendExpiration::Exact {
                    unix_timestamp: 1_900_000_000,
                },
                messages: vec![send_message(
                    SendAmount::exact("1").expect("amount is valid"),
                    SendMessageBody::Empty,
                    None,
                )],
            },
        }
    }

    /// Builds one test message with a stable destination.
    fn send_message(
        amount: SendAmount,
        body: SendMessageBody,
        state_init: Option<Boc>,
    ) -> SendMessage {
        SendMessage {
            destination: TonAddressString::try_from(DESTINATION)
                .expect("valid preview destination"),
            amount,
            body,
            bounce: false,
            state_init,
            send_mode: None,
        }
    }

    /// Fixed expiry shared by the explicit-mode signing tests.
    const VALID_UNTIL: u64 = 1_900_000_000;
    const OTHER_DESTINATION: &str =
        "0:3333333333333333333333333333333333333333333333333333333333333333";
    const THIRD_DESTINATION: &str =
        "0:4444444444444444444444444444444444444444444444444444444444444444";
    const ESCROW_DESTINATION: &str =
        "0:5555555555555555555555555555555555555555555555555555555555555555";

    /// The throwaway pre-rotation wallet on an active account at seqno 7.
    struct SigningFixture {
        source: TonAddressString,
        public_key: [u8; 32],
        record_id: NonEmptyString,
        account: FreshSendAccount,
    }

    impl SigningFixture {
        fn new() -> Self {
            let wallet = derive_wallet(PRE_ROTATION_MNEMONIC, Network::Testnet)
                .expect("fixture mnemonic derives a wallet");
            Self {
                source: TonAddressString::from_address(&wallet.address, Network::Testnet),
                public_key: wallet.key_pair.public_key,
                record_id: NonEmptyString::try_from("record").expect("record id is valid"),
                account: FreshSendAccount {
                    status: crate::AccountStatus::Active,
                    seqno: 7,
                },
            }
        }

        fn external(&self, request: &SendRequest) -> Result<PreparedTransfer, TransferError> {
            prepare_transfer(
                PRE_ROTATION_MNEMONIC.as_bytes(),
                &self.record_id,
                &self.source,
                Network::Testnet,
                request,
                &self.account,
                VALID_UNTIL,
            )
        }

        fn internal(&self, request: &SendRequest) -> Result<PreparedTransfer, TransferError> {
            prepare_internal_signed_transfer(
                PRE_ROTATION_MNEMONIC.as_bytes(),
                &self.record_id,
                &self.source,
                Network::Testnet,
                request,
                &self.account,
                VALID_UNTIL,
            )
        }

        fn pair(
            &self,
            request: &SendRequest,
        ) -> Result<(PreparedTransfer, PreparedTransfer), TransferError> {
            prepare_transfer_pair(
                PRE_ROTATION_MNEMONIC.as_bytes(),
                &self.record_id,
                &self.source,
                Network::Testnet,
                request,
                None,
                &self.account,
                VALID_UNTIL,
            )
        }

        fn emulation(&self, request: &SendRequest) -> Result<Boc, TransferError> {
            prepare_transfer_emulation(
                &self.source,
                &self.public_key,
                Network::Testnet,
                &SendPreviewRequest {
                    intent: request.intent.clone(),
                    estimate_shortfall: false,
                },
                &self.account,
                VALID_UNTIL,
            )
        }

        /// Decodes `boc`, checks each action against `served` in order, and
        /// returns the action modes.
        fn signed_modes(&self, boc: &Boc, delivery: Delivery, served: &[Served]) -> Vec<i32> {
            let actions = decode_wallet_actions(boc, &self.source, delivery);
            assert_eq!(actions.len(), served.len(), "{delivery:?} action count");
            for ((_, action), served) in actions.iter().zip(served) {
                served.assert_carried_by(action);
            }
            actions
                .into_iter()
                .map(|(mode, _)| i32::from(mode))
                .collect()
        }
    }

    /// A served message described by literals, independent of the signer.
    #[derive(Clone)]
    struct Served {
        destination: &'static str,
        nanograms: u128,
        bounce: bool,
        body: TonCell,
        state_init: Option<Boc>,
        mode: Option<i32>,
    }

    impl Served {
        /// A bounceable contract call with a raw body and the given `mode`.
        fn call(mode: Option<i32>) -> Self {
            Self::new(DESTINATION, 1_000_000_001, true, 0x0f8a_7ea5, mode)
        }

        /// A message whose raw body is the 32-bit `opcode`.
        fn new(
            destination: &'static str,
            nanograms: u128,
            bounce: bool,
            opcode: u32,
            mode: Option<i32>,
        ) -> Self {
            let mut body = TonCell::builder();
            body.write_num(&opcode, 32).expect("opcode fits");
            Self {
                destination,
                nanograms,
                bounce,
                body: body.build().expect("body cell builds"),
                state_init: None,
                mode,
            }
        }

        /// The engine message a caller builds from these served fields.
        fn message(&self) -> SendMessage {
            SendMessage {
                destination: TonAddressString::try_from(self.destination)
                    .expect("served destination is valid"),
                amount: SendAmount::exact(self.nanograms.to_string())
                    .expect("served value is valid"),
                body: SendMessageBody::RawPayload {
                    boc: Boc::try_from(self.body.to_boc().expect("body BOC encodes"))
                        .expect("body BOC validates"),
                },
                bounce: self.bounce,
                state_init: self.state_init.clone(),
                send_mode: self.mode,
            }
        }

        /// Asserts that a decoded wallet action carries exactly these fields.
        fn assert_carried_by(&self, action: &Msg<TonCell>) {
            let CommonMsgInfo::Int(info) = &action.info else {
                panic!("a wallet action must be an internal message");
            };
            assert_eq!(
                info.dst,
                TonAddress::from_str(self.destination)
                    .expect("served destination parses")
                    .to_msg_address()
            );
            assert_eq!(info.value.coins, TLBCoins::new(self.nanograms));
            assert_eq!(info.bounce, self.bounce);
            assert_eq!(action.body.value, self.body);
            if self.state_init.is_none() {
                assert!(action.init.is_none(), "no StateInit was served");
            }
        }
    }

    /// Builds one fixed-expiry request carrying `served` in order.
    fn served_request(served: &[Served]) -> SendRequest {
        SendRequest {
            operation_id: NonEmptyString::try_from("served").expect("operation id is valid"),
            force: false,
            intent: SendIntent {
                expiration: SendExpiration::Exact {
                    unix_timestamp: VALID_UNTIL,
                },
                messages: served.iter().map(Served::message).collect(),
            },
        }
    }

    /// Delivery form of a signed wallet request.
    #[derive(Debug, Clone, Copy)]
    enum Delivery {
        /// An incoming external message, as normal submission and emulation use.
        External,
        /// An owner-signed internal message, as gasless submission uses.
        Internal,
    }

    /// Decodes a complete signed wallet BOC with the vendored readers alone.
    ///
    /// The envelope must address `source` and deploy nothing; each action
    /// message must be consumed completely. Returns every action's mode and
    /// message in request order.
    fn decode_wallet_actions(
        boc: &Boc,
        source: &TonAddressString,
        delivery: Delivery,
    ) -> Vec<(u8, Msg<TonCell>)> {
        let root = TonCell::from_boc(boc.as_bytes().to_vec()).expect("signed BOC parses");
        let envelope = read_whole_message(&root);
        assert!(envelope.init.is_none(), "an active wallet is not deployed");
        let mut body = envelope.body.value.parser();
        let (modes, messages) = match delivery {
            Delivery::External => {
                let CommonMsgInfo::ExtIn(info) = &envelope.info else {
                    panic!("an external request must use an external envelope");
                };
                assert_eq!(info.dst, source.as_address().to_msg_address_int());
                let (request, _) = WalletExtMsgBody::read_signed(&mut body)
                    .expect("external wallet request decodes");
                (request.msgs_modes, request.msgs)
            }
            Delivery::Internal => {
                let CommonMsgInfo::Int(info) = &envelope.info else {
                    panic!("an internal request must use an internal envelope");
                };
                assert_eq!(info.dst, source.as_address().to_msg_address());
                let (request, _) =
                    ton::ton_wallet::WalletInternalSignedBody::read_signed(&mut body)
                        .expect("internal wallet request decodes");
                (request.msgs_modes, request.msgs)
            }
        };
        assert_eq!(modes.len(), messages.len());
        modes
            .into_iter()
            .zip(messages.iter().map(read_whole_message))
            .collect()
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

    /// Keeps a signer's intent refusal and fails on any other signing error.
    fn refusal<T>(result: Result<T, TransferError>) -> Result<T, SendIntentError> {
        result.map_err(|error| {
            let TransferError::InvalidIntent(refusal) = error else {
                panic!("unexpected signing error: {error}");
            };
            refusal
        })
    }

    /// The outcome expected from signing one served `mode`: its exact mode, or
    /// the named refusal.
    fn expected_signing(
        mode: i32,
        refusal: Option<SendModeRefusal>,
    ) -> Result<Vec<i32>, SendIntentError> {
        refusal.map_or_else(
            || Ok(vec![mode]),
            |reason| Err(SendIntentError::UnsupportedSendMode { mode, reason }),
        )
    }

    /// A served contract's code cell, with children, and its distinct data cell.
    fn served_contract_cells() -> (TonCell, TonCell) {
        let code = bytes_cell(
            &[0xc0, 0xde],
            vec![
                bytes_cell(&[0x01], Vec::new()),
                bytes_cell(&[0x02], vec![bytes_cell(&[0x6c], Vec::new())]),
            ],
        );
        let data = bytes_cell(&[0xda, 0x7a], vec![bytes_cell(&[0x03], Vec::new())]);
        (code, data)
    }

    /// Builds an ordinary cell from whole bytes and child references.
    fn bytes_cell(bytes: &[u8], children: Vec<TonCell>) -> TonCell {
        let mut cell = TonCell::builder();
        cell.write_bits(bytes, bytes.len() * 8)
            .expect("bytes fit one cell");
        for child in children {
            cell.write_ref(child).expect("child reference fits");
        }
        cell.build().expect("cell builds")
    }
}
