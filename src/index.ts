// @reducates-account/sdk — core (framework-agnostic) exports.
// For the Next.js App Router layer, import from "@reducates-account/sdk/next".

export {
  DEFAULT_ENDPOINT_PATHS,
  loadRaccountConfigFromEnv,
  loadRaccountConfigFromEnv as loadReducatesAccountConfigFromEnv,
  resolveConfig,
  type EndpointPaths,
  type HttpOptions,
  type RaccountSsoOptions,
  type ResolvedConfig,
} from "./config";
export {
  createRaccountClient,
  createRaccountClient as createReducatesAccountClient,
  type DirectoryPageParams,
  type RaccountClient,
} from "./client/client";
export {
  DIRECTORY_USER_STATUSES,
  type DirectoryUser,
  type DirectoryUserPage,
  type IntrospectionResult,
  type LauncherApp,
  type PingResult,
  type TokenPair,
  type UserInfo,
} from "./client/dto";
export {
  ConfigurationInvalidError,
  InvalidGrantError,
  RateLimitedError,
  RaccountError,
  RequestFailedError,
  TokenExchangeFailedError,
  UserInfoFailedError,
} from "./client/errors";
export {
  createPkceChallengePair,
  createState,
  pkceChallengeFromVerifier,
  timingSafeEqual,
  type PkceChallengePair,
} from "./flow/pkce";
export { verifyLauncherAccessRequest, type VerifyLauncherAccessInput } from "./launcher/access";
export { redact } from "./redact";
export {
  parseRaccountWebhook,
  parseRaccountWebhook as parseReducatesAccountWebhook,
  RACCOUNT_EVENT_TYPES,
  type KnownWebhookEvent,
  type RaccountEventType,
  type UnknownWebhookEvent,
  type UserCreatedEvent,
  type UserDeletedEvent,
  type UserReactivatedEvent,
  type UserSignedOutEvent,
  type UserSuspendedEvent,
  type UserUpdatedEvent,
  type WebhookActor,
  type WebhookEvent,
  type WebhookUserData,
} from "./webhooks/payload";
export { type HeaderSource } from "./webhooks/headers";
export {
  verifyRaccountWebhook,
  verifyRaccountWebhook as verifyReducatesAccountWebhook,
  DEFAULT_WEBHOOK_TOLERANCE_SEC,
  type VerifyWebhookInput,
  type WebhookVerifyFailure,
  type WebhookVerifyResult,
} from "./webhooks/verifier";
