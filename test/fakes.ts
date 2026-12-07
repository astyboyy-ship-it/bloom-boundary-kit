/** Credential-shaped test values, assembled at run time so no credential shape is ever committed. */
export const FAKE = {
  github: ["gh", "p_", "Z".repeat(36)].join(""),
  openai: ["s", "k-", "proj-", "Q".repeat(30)].join(""),
  pem: ["-----BEGIN ", "PRIVATE KEY-----"].join(""),
};
