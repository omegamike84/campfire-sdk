/**
 * Browser-safe Account, MFA, Recovery, Email & Device Management endpoints for @campfire/sdk.
 * Zero `node:*` imports and zero `Buffer` references.
 *
 * Verified directly against `campfire-server/src/campfire_server/routers/{auth,keys,schemas}.py`.
 * Apache-2.0 License.
 */

import type { PortableDomainContext } from "./portable_transport.ts";

export interface AuthMeResponse {
  user: Record<string, any>;
  device_id: string;
}

export interface AccountDeleteParams {
  auth_secret_b64: string;
  confirm_username: string;
  totp_code?: string | null;
}

export interface AccountDeleteResponse {
  ok: boolean;
  deleted_user_id: string;
  affected_channels: string[];
}

export interface RecoveryParamsResponse {
  recovery_salt: string;
  kdf_params_json: Record<string, unknown>;
}

export interface RecoveryChallengeParams {
  username: string;
  recovery_auth_secret_b64: string;
  totp_code?: string | null;
  backup_code?: string | null;
}

export interface RecoveryChallengeResponse {
  challenge_id: string;
  challenge_nonce_b64: string;
  expires_in_seconds: number;
  expires_at: string;
  recovery_wrapped_vault: string;
  kdf_params_json: Record<string, unknown>;
  vault_version: number;
}

export interface RecoveryCompleteParams {
  challenge_id: string;
  device_id: string;
  new_auth_salt_b64: string;
  new_auth_secret_b64: string;
  new_password_wrapped_vault: string;
  kdf_params_json: Record<string, unknown>;
  signature_b64: string;
}

export interface RecoveryCompleteResponse {
  status: string;
  vault_version: number;
  sessions_revoked: boolean;
}

export interface ResetWithTokenParams {
  reset_token: string;
  auth_salt: string;
  auth_secret_b64: string;
  recovery_salt: string;
  recovery_auth_secret_b64: string;
  device_id: string;
  device_label_ciphertext: string;
  ik_sig_pub: string;
  dk_kem_pub: string;
  device_self_sig: string;
  key_backup: Record<string, unknown>;
  totp_code?: string | null;
  backup_code?: string | null;
}

export interface MfaEnrollResponse {
  secret_b32: string;
  otpauth_uri: string;
  pending_enrollment_token: string;
}

export interface MfaConfirmResponse {
  mfa_enabled: boolean;
  backup_codes: string[];
}

export interface MfaDisableParams {
  auth_secret_b64: string;
  totp_code?: string | null;
  backup_code?: string | null;
}

export interface MfaStatusResponse {
  mfa_enabled: boolean;
  backup_codes_remaining: number;
  mfa_enrollment_required: boolean;
  email_configured: boolean;
}

export interface SetAccountEmailParams {
  email: string;
  auth_secret_b64: string;
  totp_code?: string | null;
  backup_code?: string | null;
}

export interface DeleteAccountEmailParams {
  auth_secret_b64: string;
  totp_code?: string | null;
  backup_code?: string | null;
}

export interface MyDeviceEntry {
  device_id: string;
  device_label_ciphertext: string;
  fingerprint_sha384: string;
  created_at: string;
  revoked_at?: string | null;
  is_current: boolean;
}

export interface DeviceRevokeResponse {
  device_id: string;
  user_id: string;
  revoked_at: string;
  sessions_revoked: number;
  channels_notified: number;
}

/** `GET /api/v1/auth/me` — returns `{ user, device_id }` for the active auth session. */
export function getAuthMe(ctx: PortableDomainContext): Promise<AuthMeResponse> {
  return ctx.requestJson<AuthMeResponse>("GET", "/api/v1/auth/me");
}

/** `DELETE /api/v1/auth/me` — zero-knowledge self-service account deletion. */
export function deleteAccount(
  ctx: PortableDomainContext,
  payload: AccountDeleteParams,
): Promise<AccountDeleteResponse> {
  const body: Record<string, unknown> = {
    auth_secret_b64: payload.auth_secret_b64,
    confirm_username: payload.confirm_username,
  };
  if (payload.totp_code !== undefined && payload.totp_code !== null) {
    body.totp_code = payload.totp_code;
  }
  return ctx.requestJson<AccountDeleteResponse>("DELETE", "/api/v1/auth/me", { body });
}

/** `POST /api/v1/auth/recovery/params` — enumeration-safe recovery salt & KDF lookup. */
export function recoveryParams(
  ctx: PortableDomainContext,
  username: string,
): Promise<RecoveryParamsResponse> {
  return ctx.requestJson<RecoveryParamsResponse>("POST", "/api/v1/auth/recovery/params", {
    body: { username },
    auth: false,
  });
}

/** `POST /api/v1/auth/recovery/challenge` */
export function recoveryChallenge(
  ctx: PortableDomainContext,
  payload: RecoveryChallengeParams,
): Promise<RecoveryChallengeResponse> {
  return ctx.requestJson<RecoveryChallengeResponse>("POST", "/api/v1/auth/recovery/challenge", {
    body: { ...payload },
    auth: false,
    parseMfa: true,
  });
}

/** `POST /api/v1/auth/recovery/complete` */
export function recoveryComplete(
  ctx: PortableDomainContext,
  payload: RecoveryCompleteParams,
): Promise<RecoveryCompleteResponse> {
  return ctx.requestJson<RecoveryCompleteResponse>("POST", "/api/v1/auth/recovery/complete", {
    body: { ...payload },
    auth: false,
  });
}

/** `POST /api/v1/auth/admin-reset` */
export function completeAdminReset(
  ctx: PortableDomainContext,
  payload: ResetWithTokenParams,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/auth/admin-reset", {
    body: { ...payload },
    auth: false,
    parseMfa: true,
  });
}

/** `POST /api/v1/auth/token-reset/complete` */
export function completeTokenReset(
  ctx: PortableDomainContext,
  payload: ResetWithTokenParams,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/auth/token-reset/complete", {
    body: { ...payload },
    auth: false,
    parseMfa: true,
  });
}

/** `POST /api/v1/auth/mfa/enroll` */
export function enrollMfa(ctx: PortableDomainContext): Promise<MfaEnrollResponse> {
  return ctx.requestJson<MfaEnrollResponse>("POST", "/api/v1/auth/mfa/enroll");
}

/** `POST /api/v1/auth/mfa/confirm` */
export function confirmMfa(
  ctx: PortableDomainContext,
  pendingEnrollmentToken: string,
  totpCode: string,
): Promise<MfaConfirmResponse> {
  return ctx.requestJson<MfaConfirmResponse>("POST", "/api/v1/auth/mfa/confirm", {
    body: {
      pending_enrollment_token: pendingEnrollmentToken,
      totp_code: totpCode,
    },
  });
}

/** `POST /api/v1/auth/mfa/disable` */
export function disableMfa(
  ctx: PortableDomainContext,
  payload: MfaDisableParams,
): Promise<{ mfa_enabled: boolean }> {
  return ctx.requestJson<{ mfa_enabled: boolean }>("POST", "/api/v1/auth/mfa/disable", {
    body: { ...payload },
  });
}

/** `POST /api/v1/auth/mfa/backup-codes/regenerate` */
export function regenerateMfaBackupCodes(
  ctx: PortableDomainContext,
  totpCode: string,
): Promise<{ backup_codes: string[] }> {
  return ctx.requestJson<{ backup_codes: string[] }>(
    "POST",
    "/api/v1/auth/mfa/backup-codes/regenerate",
    { body: { totp_code: totpCode } },
  );
}

/** `GET /api/v1/auth/mfa/status` */
export function getMfaStatus(ctx: PortableDomainContext): Promise<MfaStatusResponse> {
  return ctx.requestJson<MfaStatusResponse>("GET", "/api/v1/auth/mfa/status");
}

/** `PUT /api/v1/auth/email` */
export function setAccountEmail(
  ctx: PortableDomainContext,
  payload: SetAccountEmailParams,
): Promise<{ email_configured: boolean }> {
  return ctx.requestJson<{ email_configured: boolean }>("PUT", "/api/v1/auth/email", {
    body: { ...payload },
  });
}

/** `DELETE /api/v1/auth/email` */
export function deleteAccountEmail(
  ctx: PortableDomainContext,
  payload: DeleteAccountEmailParams,
): Promise<void> {
  return ctx.requestJson<void>("DELETE", "/api/v1/auth/email", {
    body: { ...payload },
  });
}

/** `POST /api/v1/auth/smtp-reset/request` */
export function requestSmtpReset(
  ctx: PortableDomainContext,
  email: string,
): Promise<{ status: string }> {
  return ctx.requestJson<{ status: string }>("POST", "/api/v1/auth/smtp-reset/request", {
    body: { email },
    auth: false,
  });
}

/** `GET /api/v1/keys/devices` */
export function listAllDevices(
  ctx: PortableDomainContext,
  includeRevoked = false,
): Promise<MyDeviceEntry[]> {
  const qs = includeRevoked ? "?include_revoked=true" : "";
  return ctx.requestJson<MyDeviceEntry[]>("GET", `/api/v1/keys/devices${qs}`);
}

/** `POST /api/v1/keys/devices/{device_id}/revoke` */
export function revokeDevice(
  ctx: PortableDomainContext,
  deviceId: string,
): Promise<DeviceRevokeResponse> {
  return ctx.requestJson<DeviceRevokeResponse>(
    "POST",
    `/api/v1/keys/devices/${encodeURIComponent(deviceId)}/revoke`,
  );
}

/** `DELETE /api/v1/keys/devices/{device_id}` */
export function deleteDevice(
  ctx: PortableDomainContext,
  deviceId: string,
): Promise<void> {
  return ctx.requestJson<void>(
    "DELETE",
    `/api/v1/keys/devices/${encodeURIComponent(deviceId)}`,
  );
}

/** `GET /api/v1/users/{user_id}/keys` */
export function getUserKeys(
  ctx: PortableDomainContext,
  userId: string,
  includeRevoked = false,
): Promise<Record<string, any>[]> {
  const qs = includeRevoked ? "?include_revoked=true" : "";
  return ctx.requestJson<Record<string, any>[]>(
    "GET",
    `/api/v1/users/${encodeURIComponent(userId)}/keys${qs}`,
  );
}
