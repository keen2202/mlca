// Standard browser WebAuthn (ES256 & EdDSA) + CSRF-protected MLCA auth endpoints (`docs/02 §3`).
// Zero persistent browser storage is used anywhere in this module.

export interface AuthStatus {
  authenticated: boolean;
  tailnetFqdn: string;
  browserIdleClearSecs: number;
  deviceId?: string;
  label?: string;
  sessionExpiresAtMs?: number;
}

export interface AuthFinishResult {
  authenticated?: boolean;
  reasserted?: boolean;
  deviceId: string;
  label?: string;
  sessionExpiresAtMs: number;
}

export interface WsTicketResponse {
  wsTicket: string;
  ttlSecs: number;
}

const CSRF_HEADERS: Record<string, string> = {
  "Content-Type": "application/json",
  "X-MLCA-CSRF": "1",
};

export function base64UrlToBytes(input: string): Uint8Array {
  const pad = "=".repeat((4 - (input.length % 4)) % 4);
  const b64 = (input + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64Url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export class AuthHttpError extends Error {
  constructor(
    public readonly status: number,
    message: string
  ) {
    super(message);
    this.name = "AuthHttpError";
  }
}

async function parseJsonOrThrow<T>(resp: Response): Promise<T> {
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const msg =
      typeof (data as { error?: unknown }).error === "string"
        ? (data as { error: string }).error
        : `HTTP ${resp.status}`;
    throw new AuthHttpError(resp.status, msg);
  }
  return data as T;
}

export async function fetchAuthStatus(): Promise<AuthStatus> {
  const resp = await fetch("/v1/auth/status", {
    method: "GET",
    credentials: "same-origin",
    cache: "no-store",
  });
  return parseJsonOrThrow<AuthStatus>(resp);
}

export async function pairDevice(pairingCode: string): Promise<AuthFinishResult> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error("当前浏览器不支持标准 WebAuthn（请通过可信 HTTPS 访问）");
  }

  const beginResp = await fetch("/v1/auth/pair/begin", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: CSRF_HEADERS,
    body: JSON.stringify({ pairingCode: pairingCode.trim() }),
  });
  const beginData = await parseJsonOrThrow<{
    challengeId: string;
    publicKey: {
      rp: { id: string; name: string };
      user: { id: string; name: string; displayName: string };
      challenge: string;
      pubKeyCredParams: PublicKeyCredentialParameters[];
      timeout: number;
      attestation: AttestationConveyancePreference;
      authenticatorSelection: AuthenticatorSelectionCriteria;
    };
  }>(beginResp);

  const creationOptions: PublicKeyCredentialCreationOptions = {
    rp: beginData.publicKey.rp,
    user: {
      id: base64UrlToBytes(beginData.publicKey.user.id) as BufferSource,
      name: beginData.publicKey.user.name,
      displayName: beginData.publicKey.user.displayName,
    },
    challenge: base64UrlToBytes(beginData.publicKey.challenge) as BufferSource,
    pubKeyCredParams: beginData.publicKey.pubKeyCredParams,
    timeout: beginData.publicKey.timeout,
    attestation: beginData.publicKey.attestation,
    authenticatorSelection: beginData.publicKey.authenticatorSelection,
  };

  const cred = (await navigator.credentials.create({
    publicKey: creationOptions,
  })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error("WebAuthn 注册已取消");
  }
  const attResp = cred.response as AuthenticatorAttestationResponse;

  const finishResp = await fetch("/v1/auth/pair/finish", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: CSRF_HEADERS,
    body: JSON.stringify({
      challengeId: beginData.challengeId,
      credential: {
        id: cred.id,
        rawId: bytesToBase64Url(cred.rawId),
        type: cred.type,
        response: {
          clientDataJSON: bytesToBase64Url(attResp.clientDataJSON),
          attestationObject: bytesToBase64Url(attResp.attestationObject),
        },
      },
    }),
  });
  return parseJsonOrThrow<AuthFinishResult>(finishResp);
}

async function runAssertion(
  challengeId: string,
  pk: {
    challenge: string;
    rpId: string;
    timeout: number;
    userVerification: UserVerificationRequirement;
    allowCredentials: Array<{ type: "public-key"; id: string }>;
  }
) {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error("当前浏览器不支持标准 WebAuthn");
  }
  const requestOptions: PublicKeyCredentialRequestOptions = {
    challenge: base64UrlToBytes(pk.challenge) as BufferSource,
    rpId: pk.rpId,
    timeout: pk.timeout,
    userVerification: pk.userVerification,
    allowCredentials: pk.allowCredentials.map((c) => ({
      type: c.type,
      id: base64UrlToBytes(c.id) as BufferSource,
    })),
  };

  const cred = (await navigator.credentials.get({
    publicKey: requestOptions,
  })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error("WebAuthn 登录验证已取消");
  }
  const assertResp = cred.response as AuthenticatorAssertionResponse;
  return {
    challengeId,
    credential: {
      id: cred.id,
      rawId: bytesToBase64Url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bytesToBase64Url(assertResp.clientDataJSON),
        authenticatorData: bytesToBase64Url(assertResp.authenticatorData),
        signature: bytesToBase64Url(assertResp.signature),
      },
    },
  };
}

export async function loginDevice(): Promise<AuthFinishResult> {
  const beginResp = await fetch("/v1/auth/login/begin", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: CSRF_HEADERS,
    body: JSON.stringify({}),
  });
  const beginData = await parseJsonOrThrow<{
    challengeId: string;
    publicKey: {
      challenge: string;
      rpId: string;
      timeout: number;
      userVerification: UserVerificationRequirement;
      allowCredentials: Array<{ type: "public-key"; id: string }>;
    };
  }>(beginResp);

  const payload = await runAssertion(beginData.challengeId, beginData.publicKey);
  const finishResp = await fetch("/v1/auth/login/finish", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: CSRF_HEADERS,
    body: JSON.stringify(payload),
  });
  return parseJsonOrThrow<AuthFinishResult>(finishResp);
}

export async function reassertSession(): Promise<AuthFinishResult> {
  const beginResp = await fetch("/v1/auth/reassert", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: CSRF_HEADERS,
    body: JSON.stringify({}),
  });
  const beginData = await parseJsonOrThrow<{
    challengeId: string;
    publicKey: {
      challenge: string;
      rpId: string;
      timeout: number;
      userVerification: UserVerificationRequirement;
      allowCredentials: Array<{ type: "public-key"; id: string }>;
    };
  }>(beginResp);

  const payload = await runAssertion(beginData.challengeId, beginData.publicKey);
  const finishResp = await fetch("/v1/auth/reassert", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: CSRF_HEADERS,
    body: JSON.stringify(payload),
  });
  return parseJsonOrThrow<AuthFinishResult>(finishResp);
}

export async function fetchWsTicket(): Promise<WsTicketResponse> {
  const resp = await fetch("/v1/auth/ws-ticket", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: CSRF_HEADERS,
    body: JSON.stringify({}),
  });
  return parseJsonOrThrow<WsTicketResponse>(resp);
}

export async function logoutSession(): Promise<void> {
  await fetch("/v1/auth/logout", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: CSRF_HEADERS,
    body: JSON.stringify({}),
  });
}
