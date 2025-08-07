// test-messenger.js

const { expect } = require("chai");
const Messenger = require("../messenger");
const { generateECDSA, signECDSA, exportPublicKey } = require("../lib");

describe("Messenger End-to-End Tests", function () {
  let alice, bob, certAuthorityKeypair;

  before(async function () {
    certAuthorityKeypair = await generateECDSA();
    const caPublicKey = await exportPublicKey(certAuthorityKeypair.publicKey);
    alice = new Messenger(caPublicKey);
    bob = new Messenger(caPublicKey);
  });

  it("should exchange certificates successfully", async function () {
    const aliceCert = await alice.generateCertificate("Alice");
    const bobCert = await bob.generateCertificate("Bob");

    const aliceSig = await signECDSA(aliceCert, certAuthorityKeypair.privateKey);
    const bobSig = await signECDSA(bobCert, certAuthorityKeypair.privateKey);

    await alice.receiveCertificate(bobCert, bobSig);
    await bob.receiveCertificate(aliceCert, aliceSig);
  });

  it("should encrypt and decrypt a message", async function () {
    const message = "Hello Bob! Secure message here.";
    const [header, ciphertext] = await alice.sendMessage("Bob", message);
    const received = await bob.receiveMessage("Alice", [header, ciphertext]);
    expect(received).to.equal(message);
  });

  it("should maintain forward secrecy", async function () {
    const msg1 = await alice.sendMessage("Bob", "First");
    await bob.receiveMessage("Alice", msg1);

    const msg2 = await alice.sendMessage("Bob", "Second");
    await bob.receiveMessage("Alice", msg2);

    const msg3 = await alice.sendMessage("Bob", "Third");
    await bob.receiveMessage("Alice", msg3);
  });

  it("should handle out-of-order messages", async function () {
    const msgA = await alice.sendMessage("Bob", "Message A");
    const msgB = await alice.sendMessage("Bob", "Message B");
    const msgC = await alice.sendMessage("Bob", "Message C");

    // Receive out of order: B, A, C
    const outOfOrder1 = await bob.receiveMessage("Alice", msgB);
    const outOfOrder2 = await bob.receiveMessage("Alice", msgA);
    const outOfOrder3 = await bob.receiveMessage("Alice", msgC);

    expect(outOfOrder1).to.equal("Message B");
    expect(outOfOrder2).to.equal("Message A");
    expect(outOfOrder3).to.equal("Message C");
  });

  it("should throw error for dropped message with unrecoverable key", async function () {
    const msg1 = await alice.sendMessage("Bob", "Msg 1");
    const msg2 = await alice.sendMessage("Bob", "Msg 2");
    const msg3 = await alice.sendMessage("Bob", "Msg 3");

    // Drop msg2 (simulate by not delivering it)
    await bob.receiveMessage("Alice", msg1);
    await bob.receiveMessage("Alice", msg3);

    // Now try to deliver msg2 (should throw because key was skipped and not cached)
    try {
      await bob.receiveMessage("Alice", msg2);
      throw new Error("Should have thrown for dropped message");
    } catch (err) {
      expect(err.message).to.match(/Missing message key/);
    }
  });
});
