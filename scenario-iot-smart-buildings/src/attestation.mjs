import { createRemoteJWKSet, jwtVerify } from 'jose';

export function validateClaims(payload, { kind, expectedPolicyHash, vmId, nonce }) {
  if (kind === 'aci') {
    if (payload['x-ms-attestation-type'] !== 'sevsnpvm' ||
        payload['x-ms-compliance-status'] !== 'azure-compliant-uvm' ||
        ![false, 'false'].includes(payload['x-ms-sevsnpvm-is-debuggable']) ||
        payload['x-ms-sevsnpvm-hostdata'] !== expectedPolicyHash) {
      throw new Error('ACI hardware, debug state or CCE policy measurement did not match');
    }
  } else {
    const vm = payload['x-ms-isolation-tee'] || {};
    const runtime = payload['x-ms-runtime']?.['client-payload'] || {};
    if (payload['x-ms-attestation-type'] !== 'azurevm' ||
        vm['x-ms-attestation-type'] !== 'sevsnpvm' ||
        vm['x-ms-compliance-status'] !== 'azure-compliant-cvm' ||
        payload.secureboot !== true ||
        ![false, 'false'].includes(vm['x-ms-sevsnpvm-is-debuggable']) ||
        payload['x-ms-azurevm-vmid']?.toLowerCase() !== vmId?.toLowerCase() ||
        !nonce || runtime.nonce !== nonce) {
      throw new Error('Database CVM SEV-SNP evidence did not match');
    }
  }
}

export class Evidence {
  constructor(issuer, kind, expectedPolicyHash, vmId) {
    this.issuer = issuer.replace(/\/$/, '');
    this.kind = kind;
    this.expectedPolicyHash = expectedPolicyHash;
    this.vmId = vmId;
    this.keys = createRemoteJWKSet(new URL(`${this.issuer}/certs`));
    this.current = { status: 'unavailable', verifiedAt: null, expiresAt: null,
      issuer: this.issuer, claims: {}, error: 'Attestation has not completed' };
  }
  async accept(token, nonce) {
    const { payload } = await jwtVerify(token, this.keys, { issuer: this.issuer, algorithms: ['RS256'],
      maxTokenAge: '10m', requiredClaims: ['iat', 'exp'] });
    validateClaims(payload, { kind: this.kind, expectedPolicyHash: this.expectedPolicyHash, vmId: this.vmId, nonce });
    this.current = { status: 'verified', verifiedAt: new Date().toISOString(),
      expiresAt: new Date(payload.exp * 1000).toISOString(), issuer: this.issuer, claims: payload, error: null };
    return this.snapshot();
  }
  fail(error) {
    this.current = { ...this.current, status: 'unavailable', error: error.message };
  }
  snapshot() {
    if (this.current.status === 'verified' && Date.parse(this.current.expiresAt) <= Date.now()) {
      return { ...this.current, status: 'unavailable', error: 'Attestation evidence expired' };
    }
    return this.current;
  }
}
