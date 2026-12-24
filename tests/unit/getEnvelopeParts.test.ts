import { Keypair, StrKey } from "@stellar/stellar-sdk";
import { getEnvelopeParts, getTxData } from "../../src/helpers/getTxData";
import { getTxResourceBreakdown } from "../../src/helpers/getTxResourceBreakdown";

const keyHex = Buffer.from(
  StrKey.decodeEd25519PublicKey(Keypair.random().publicKey()),
).toString("hex");
const sigHex = "ab".repeat(64);

const tx = {
  source_account: "GSOURCE",
  fee: 100,
  operations: [{ body: { payment: {} } }],
  ext: { v1: { resource_fee: "40", resources: { instructions: 7 } } },
};
const decorated = { hint: "01020304", signature: sigHex };
// SHA-256 of "abc" ends in f20015ad
const hashX = { hash_x: "616263" };
const keyed = { ed25519: { ed25519: keyHex, signature: sigHex } };

const v1 = { tx: { tx, signatures: [decorated] } };
const v2 = { tx_v2: { tx, signatures: [hashX, keyed] } };

describe("getEnvelopeParts()", () => {
  it("reads a V1 envelope", () => {
    const parts = getEnvelopeParts(v1);
    expect(parts.transaction).toBe(tx);
    expect(parts.signatures).toEqual([decorated]);
    expect(parts.feeBumpTx).toBeUndefined();
  });

  it("reads a V2 envelope and normalizes typed signatures", () => {
    const { transaction, signatures } = getEnvelopeParts(v2);
    expect(transaction).toBe(tx);
    expect(signatures).toEqual([
      { hint: "f20015ad", signature: "616263" },
      {
        hint: keyHex.slice(-8),
        signature: sigHex,
        publicKey: StrKey.encodeEd25519PublicKey(Buffer.from(keyHex, "hex")),
      },
    ]);
  });

  it("normalizes ML-DSA signatures without a public key", () => {
    const mlDsaSig = "ef".repeat(3309);
    const { signatures } = getEnvelopeParts({
      tx_v2: {
        tx,
        signatures: [
          keyed,
          {
            ml_dsa65: {
              key_id: "cd".repeat(32),
              signature: mlDsaSig,
            },
          },
        ],
      },
    });
    expect(signatures?.[1]).toEqual({
      hint: "cdcdcdcd",
      signature: mlDsaSig,
    });
  });

  it.each([
    ["V1 inner", v1, decorated],
    ["V2 inner", v2, { hint: "f20015ad", signature: "616263" }],
  ])("reads a fee bump with a %s", (_name, inner_tx, firstSignature) => {
    const parts = getEnvelopeParts({
      tx_fee_bump: { tx: { fee_source: "GFEE", fee: "400", inner_tx } },
    });
    expect(parts.transaction).toBe(tx);
    expect(parts.feeBumpTx.tx.fee_source).toBe("GFEE");
    expect(parts.signatures?.[0]).toEqual(firstSignature);
  });

  it("reads a V2 fee bump", () => {
    const parts = getEnvelopeParts({
      tx_fee_bump_v2: { tx: { fee_source: "GFEE", fee: "400", inner_tx: v2 } },
    });
    expect(parts.transaction).toBe(tx);
    expect(parts.signatures).toHaveLength(2);
  });
});

describe("V2 envelopes in tx helpers", () => {
  const response = (envelopeJson: any) =>
    ({ envelopeJson, status: "NOT_FOUND" }) as any;

  it("getTxData exposes operations and signatures", () => {
    const data = getTxData(response(v2));
    expect(data.operations).toHaveLength(1);
    expect(data.signatures).toHaveLength(2);
  });

  it("getTxResourceBreakdown reads V2 resources", () => {
    const res = getTxResourceBreakdown(undefined, response(v2));
    expect(res.instructions).toBe(7);
  });
});
