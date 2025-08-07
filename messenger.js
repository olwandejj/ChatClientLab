// messenger.js

class Messenger {
  constructor(trustedPublicKey) {
    // Save the public key of the trusted certificate authority
    this.trustedPublicKey = trustedPublicKey;
    this.certificates = {}; // Map of username to their signed certificate
    this.sessions = {}; // Map of username to current session state (Double Ratchet keys)
  }

  // Generate an ElGamal keypair and wrap it in a certificate
  async generateCertificate(username) {
    this.username = username;
    this.elgamalKeyPair = await generateEG();
    const exportedKey = await exportPublicKey(this.elgamalKeyPair.publicKey);
    return {
      username,
      elgamalPubKey: exportedKey
    };
  }

  // Verify and store a received certificate
  async receiveCertificate(cert, signature) {
    const verified = await verifyECDSA(cert, signature, this.trustedPublicKey);
    if (!verified) throw new Error("Tampered certificate");
    this.certificates[cert.username] = cert;
  }

  // Internal function to initialize session using ElGamal DH exchange
  async _setupSession(username) {
    const cert = this.certificates[username];
    const userPubKey = await importPublicKey(cert.elgamalPubKey);
    const DH = await computeDH(this.elgamalKeyPair.privateKey, userPubKey);
    const rootKey = await HKDF(DH, "root key");
    this.sessions[username] = {
      rootKey,
      sendingChainKey: null,
      receivingChainKey: null,
      DHs: this.elgamalKeyPair, // Our key pair
      DHr: userPubKey           // Recipient's public key
    };
  }

  // Send a message to the specified user
  async sendMessage(username, plaintext) {
    if (!this.sessions[username]) await this._setupSession(username);
    const session = this.sessions[username];

    // Generate new DH key pair (ratchet)
    const newDHs = await generateEG();
    const DHResult = await computeDH(newDHs.privateKey, session.DHr);

    // Derive new root key and sending chain key
    const newRootKey = await HKDF(DHResult, session.rootKey);
    const sendingChainKey = await HKDF(newRootKey, "sending chain");

    // Derive message encryption key
    const messageKey = await HMACtoAESKey(sendingChainKey, "message key");
    const receiverIV = genRandomSalt();

    // Encrypt message key for government
    const govKeyDH = await computeDH(newDHs.privateKey, governmentPublicKey);
    const aesKey = await HMACtoAESKey(govKeyDH, govEncryptionDataStr);
    const ivGov = genRandomSalt();
    const [vGov, cGov] = await elgamalEncrypt(aesKey, messageKey, ivGov);

    // Build header with new DH public key and surveillance fields
    const header = {
      DHs: await exportPublicKey(newDHs.publicKey),
      vGov,
      cGov,
      ivGov,
      receiverIV
    };

    // Encrypt the message with the derived message key
    const ciphertext = await aesEncrypt(messageKey, plaintext, header);

    // Update session state
    session.rootKey = newRootKey;
    session.sendingChainKey = sendingChainKey;
    session.DHs = newDHs;

    return [header, ciphertext];
  }

  // Receive a message from the specified user
  async receiveMessage(username, [header, ciphertext]) {
    if (!this.sessions[username]) await this._setupSession(username);
    const session = this.sessions[username];

    // Import the sender's DH public key from the header
    const DHs = await importPublicKey(header.DHs);

    // Check for DH ratchet (new key received)
    if (!await keysEqual(DHs, session.DHr)) {
      const DHResult = await computeDH(session.DHs.privateKey, DHs);
      const newRootKey = await HKDF(DHResult, session.rootKey);
      const receivingChainKey = await HKDF(newRootKey, "receiving chain");

      // Update session state
      session.rootKey = newRootKey;
      session.receivingChainKey = receivingChainKey;
      session.DHr = DHs;
    }

    // Derive message decryption key
    const messageKey = await HMACtoAESKey(session.receivingChainKey, "message key");

    // Decrypt message
    const plaintext = await aesDecrypt(messageKey, ciphertext, header);

    // Ratchet receiving chain key forward
    session.receivingChainKey = await HKDF(session.receivingChainKey, "next recv chain");

    return plaintext;
  }
} 
