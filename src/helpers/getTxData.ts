import { BigNumber } from "bignumber.js";
import { hash, StrKey } from "@stellar/stellar-sdk";
import { isSorobanOperationType } from "@/helpers/sorobanUtils";
import { getTxResultMetaJsonVersionData } from "@/helpers/getTxResultMetaJsonVersionData";
import { RpcTxJsonResponse } from "@/types/types";

type SignatureJson = {
  hint: string;
  signature: string;
  publicKey?: string;
};

// V0/V1 signatures are `{hint, signature}`. In a V2 envelope (CAP-0091) each
// entry is typed: `{ed25519: {ed25519, signature}}` or `{hash_x: preimage}`.
// They get the hint their signer key has (its last 4 bytes) so they render like
// V1 rows, plus the public key if there is one.
const normalizeSignatures = (
  signatures: any[] | undefined,
): SignatureJson[] | undefined =>
  signatures?.map((sig) => {
    if (sig?.ed25519) {
      const { ed25519: key, signature } = sig.ed25519;
      return {
        hint: key.slice(-8),
        signature,
        publicKey: StrKey.encodeEd25519PublicKey(Buffer.from(key, "hex")),
      };
    }

    if (typeof sig?.hash_x === "string") {
      const signerKey = Buffer.from(hash(Buffer.from(sig.hash_x, "hex")));
      return {
        hint: signerKey.toString("hex").slice(-8),
        signature: sig.hash_x,
      };
    }

    // ML-DSA (CAP-0092) is identified by a key hash, so it has no public key
    // to show or verify against; the hint is the last 4 bytes of the key ID.
    if (sig?.ml_dsa65) {
      const { key_id: keyId, signature } = sig.ml_dsa65;
      return { hint: keyId.slice(-8), signature };
    }

    return sig;
  });

/**
 * Resolves the transaction, its signatures and the fee bump (if any) from an
 * RPC `envelopeJson`, for V0/V1 and V2 envelopes and either fee bump inner type.
 */
export const getEnvelopeParts = (envelopeJson: any) => {
  const feeBumpTx = envelopeJson?.tx_fee_bump ?? envelopeJson?.tx_fee_bump_v2;
  const inner = feeBumpTx?.tx?.inner_tx;
  const source = feeBumpTx
    ? (inner?.tx ?? inner?.tx_v2)
    : (envelopeJson?.tx ?? envelopeJson?.tx_v2);

  return {
    feeBumpTx,
    transaction: source?.tx,
    signatures: normalizeSignatures(source?.signatures),
  };
};

export const getTxData = (txDetails: RpcTxJsonResponse | null) => {
  const { feeBumpTx, transaction, signatures } = getEnvelopeParts(
    txDetails?.envelopeJson,
  );
  const operations = transaction?.operations;

  const isSorobanTx = () => {
    if (operations?.length > 1) {
      return false;
    }

    const firstTxOp = operations?.[0]?.body;
    const firstTxOpType = firstTxOp ? Object.keys(firstTxOp)[0] : null;

    return firstTxOpType ? isSorobanOperationType(firstTxOpType) : false;
  };

  return {
    feeBumpTx,
    transaction,
    operations,
    isSorobanTx: isSorobanTx(),
    signatures,
    feeBreakdown:
      txDetails && txDetails.status !== "NOT_FOUND"
        ? feeBreakdown(txDetails)
        : null,
    txHash: txDetails?.txHash,
  };
};

const feeBreakdown = (txDetails: RpcTxJsonResponse) => {
  const resultMetaJson = getTxResultMetaJsonVersionData(
    txDetails?.resultMetaJson,
  );

  // Proposed fees
  const { feeBumpTx, transaction } = getEnvelopeParts(txDetails?.envelopeJson);
  const maxFee = feeBumpTx?.tx?.fee || transaction?.fee;
  const maxResourceFee = transaction?.ext?.v1?.resource_fee;
  // inclusionFee = maxFee - maxResourceFee
  const inclusionFee = BigNumber(maxFee)
    .minus(maxResourceFee || 0)
    .toString();
  const nonRefundable =
    resultMetaJson?.soroban_meta?.ext?.v1
      ?.total_non_refundable_resource_fee_charged;
  // refundable = maxResourceFee - nonRefundable
  const refundable =
    maxResourceFee && nonRefundable
      ? BigNumber(maxResourceFee).minus(nonRefundable).toString()
      : undefined;

  // Final fees
  const finalFeeCharged = txDetails?.resultJson?.fee_charged;
  const finalNonRefundable = nonRefundable;
  const finalRefundable =
    resultMetaJson?.soroban_meta?.ext?.v1
      ?.total_refundable_resource_fee_charged;
  // finalResourceFeeCharged = finalNonRefundable + finalRefundable
  const finalResourceFeeCharged =
    finalNonRefundable && finalRefundable
      ? BigNumber(finalNonRefundable).plus(finalRefundable).toString()
      : undefined;
  // finalInclusionFee = finalFeeCharged - finalResourceFeeCharged
  const finalInclusionFee = finalResourceFeeCharged
    ? BigNumber(finalFeeCharged).minus(finalResourceFeeCharged).toString()
    : undefined;
  // finalRefunded = maxFee - finalFeeCharged
  const finalRefunded = BigNumber(maxFee).minus(finalFeeCharged).toString();

  // Refunded fees
  const refundedInclusionFee = finalInclusionFee
    ? BigNumber(inclusionFee).minus(finalInclusionFee).toString()
    : undefined;
  const refundedResourceFee = finalResourceFeeCharged
    ? BigNumber(maxResourceFee).minus(finalResourceFeeCharged).toString()
    : undefined;
  const refundedRefundable = refundable
    ? BigNumber(refundable).minus(finalRefundable).toString()
    : undefined;
  const refundedNonRefundable = nonRefundable
    ? BigNumber(nonRefundable).minus(finalNonRefundable).toString()
    : undefined;

  return {
    maxFee: maxFee?.toString(),
    maxResourceFee: maxResourceFee?.toString(),
    inclusionFee,
    nonRefundable: nonRefundable?.toString(),
    refundable,
    finalFeeCharged: finalFeeCharged?.toString(),
    finalNonRefundable: finalNonRefundable?.toString(),
    finalRefundable: finalRefundable?.toString(),
    finalResourceFeeCharged,
    finalInclusionFee,
    finalRefunded,
    refundedInclusionFee,
    refundedResourceFee,
    refundedRefundable,
    refundedNonRefundable,
  };
};
