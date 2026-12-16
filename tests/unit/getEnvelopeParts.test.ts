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
const legacy = { hint: "01020304", signature: sigHex };
const keyed = { ed25519: { ed25519: keyHex, signature: sigHex } };

const v1 = { tx: { tx, signatures: [legacy] } };
const v2 = { tx_v2: { tx, signatures: [{ legacy }, keyed] } };

describe("getEnvelopeParts()", () => {
  it("reads a V1 envelope", () => {
    const parts = getEnvelopeParts(v1);
    expect(parts.transaction).toBe(tx);
    expect(parts.signatures).toEqual([legacy]);
    expect(parts.feeBumpTx).toBeUndefined();
  });

  it("reads a V2 envelope and normalizes keyed signatures", () => {
    const { transaction, signatures } = getEnvelopeParts(v2);
    expect(transaction).toBe(tx);
    expect(signatures).toEqual([
      legacy,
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
          { legacy },
          {
            ml_dsa65: {
              key_id: "cd".repeat(32),
              scope: "01".repeat(16),
              signature: mlDsaSig,
            },
          },
        ],
      },
    });
    expect(signatures?.[1]).toEqual({
      hint: "cdcdcdcd",
      signature: mlDsaSig,
      scope: "01".repeat(16),
    });
  });

  it.each([
    ["V1 inner", { tx: { tx, signatures: [legacy] } }],
    ["V2 inner", v2],
  ])("reads a fee bump with a %s", (_name, inner_tx) => {
    const parts = getEnvelopeParts({
      tx_fee_bump: { tx: { fee_source: "GFEE", fee: "400", inner_tx } },
    });
    expect(parts.transaction).toBe(tx);
    expect(parts.feeBumpTx.tx.fee_source).toBe("GFEE");
    expect(parts.signatures?.[0]).toEqual(legacy);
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
