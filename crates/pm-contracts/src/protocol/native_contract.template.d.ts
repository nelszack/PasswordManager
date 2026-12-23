// Generated from Rust native-operation policy; do not edit by hand.
export type SenderRole = "popup" | "prompt" | "picker" | "duoPrompt" | "background";
export type ItemKind = "login" | "secure-note" | "payment-card" | "identity" | "wifi" | "software-license" | "ssh-key" | "api-secret";
export type OperationState = __OPERATION_STATES__;
export interface OperationReceipt { operationId: string; state: OperationState; revision: number | null; }
export interface ItemSummary { id: number; revision: number; name: string; username: string | null; kind: ItemKind; urls: string[]; has_totp: boolean; has_duo: boolean; }
export interface ItemPage { items: ItemSummary[]; total: number; revision?: number; cursor?: string; truncated?: boolean; }
export interface LoginSaveReview { alreadySaved: ItemSummary | null; candidates: ItemSummary[]; usernameMatches: number[]; target: ItemSummary | null; preferUpdate: boolean; }
export interface CustomField { name: string; value: string; secret: boolean; }
export interface BrowserLogin { id: number; revision: number; name: string; username: string | null; password: string; has_totp: boolean; }
export interface AutofillItem { id: number; revision: number; name: string; kind: ItemKind; username: string | null; values: Readonly<Record<string, string>>; }
export interface ServerStatus { locked: boolean; version: string; warning: string | null; vault_revision: number | null; cloud_warning: string | null; password_check?: boolean; }
export interface PasskeyChoice { id: number; revision: number; rp_id: string; user_name: string; display_name: string; }
export interface PasskeyCredentialJSON { id: string; rawId: string; type: "public-key"; authenticatorAttachment: string; clientExtensionResults: Record<string, unknown>; response: Record<string, unknown>; }
export type Authenticator = { code: string; mode: "totp"; expires_in: number; counter: null } | { code: string; mode: "hotp"; expires_in: null; counter: string };
export interface DuoRequest { id: string; application: string; username: string; location: string; summary: string; expires_at: number; code_digits: number | null; unsupported: string | null; fingerprint: string; }
export interface NativeRequests {
__REQUESTS__}
export interface NativeResults {
__RESULTS__}
export type NativeAction = keyof NativeRequests;
export interface NativePolicy { readonly mutates: boolean; readonly lane: "control" | "work" | "duo" | "approval"; readonly timeoutMs: number; readonly allowedSenders: readonly SenderRole[]; readonly requiredFields: readonly string[]; readonly optionalFields: readonly string[]; readonly resultShape: string; }
export const protocolVersion: __PROTOCOL_VERSION__;
export const operations: Readonly<Record<NativeAction, NativePolicy>>;
export interface ItemProfile { title: string; owner: string; secret: string; }
export const itemProfiles: Readonly<Record<ItemKind, ItemProfile>>;
export interface OperationClassification { readonly settled: boolean; readonly needsReview: boolean; readonly committed: boolean; }
export const operationStates: Readonly<Record<OperationState, OperationClassification>>;
export function validateRequest<K extends NativeAction>(action: K, fields: NativeRequests[K]): NativeRequests[K];
export function validateResult<K extends NativeAction>(action: K, data: unknown): NativeResults[K];
export type NativeResponse<K extends NativeAction> = { id: number; protocolVersion: number; nativeVersion: string; sessionId?: string; success: true; data: NativeResults[K]; operation?: OperationReceipt; operationId?: string } | { id: number; protocolVersion: number; nativeVersion: string; sessionId?: string; success: false; error: string; uncertain?: boolean; operationId?: string; operation?: OperationReceipt; code?: number };
