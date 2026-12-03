"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  AuthView: () => AuthView,
  MagicLinkForm: () => MagicLinkForm,
  OrganizationSwitcher: () => OrganizationSwitcher,
  OtpVerificationForm: () => OtpVerificationForm,
  PasskeyButton: () => PasskeyButton,
  PasskeyManager: () => PasskeyManager,
  SignInForm: () => SignInForm,
  SignUpForm: () => SignUpForm,
  TwoFactorChallenge: () => TwoFactorChallenge,
  createMagicLinkController: () => createMagicLinkController,
  createOrganizationSwitcherController: () => createOrganizationSwitcherController,
  createOtpController: () => createOtpController,
  createPasskeyController: () => createPasskeyController,
  createSignInController: () => createSignInController,
  createSignUpController: () => createSignUpController,
  createTwoFactorController: () => createTwoFactorController,
  evaluatePasswordStrength: () => evaluatePasswordStrength
});
module.exports = __toCommonJS(index_exports);

// src/controllers.ts
var import_react = require("@sea-auth/react");
function createControllerStore(initial) {
  let state = Object.freeze(initial);
  const listeners = /* @__PURE__ */ new Set();
  return {
    getState: () => state,
    subscribe: (listener) => {
      listeners.add(listener);
      listener(state);
      return () => {
        listeners.delete(listener);
      };
    },
    setState: (patch) => {
      state = Object.freeze({ ...state, ...patch });
      for (const listener of listeners) {
        listener(state);
      }
    }
  };
}
function evaluatePasswordStrength(password, minLength = 12) {
  const meetsMinimum = password.length >= minLength;
  let scoreNum = 0;
  if (password.length >= minLength) scoreNum += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) scoreNum += 1;
  if (/\d/.test(password)) scoreNum += 1;
  if (/[^a-zA-Z0-9]/.test(password)) scoreNum += 1;
  const score = Math.min(4, scoreNum);
  const label = score <= 1 ? "Weak" : score === 2 ? "Fair" : score === 3 ? "Good" : "Strong";
  return { score, label, meetsMinimum };
}
function createSignInController(client, options = {}) {
  const store = createControllerStore({
    email: "",
    password: "",
    status: "idle",
    error: null,
    result: null
  });
  return {
    getState: store.getState,
    subscribe: store.subscribe,
    setEmail(email) {
      store.setState({ email, error: null });
    },
    setPassword(password) {
      store.setState({ password, error: null });
    },
    getOAuthUrl(provider, redirectTo) {
      return client.oauth.getAuthorizationUrl(
        provider,
        redirectTo !== void 0 ? { redirectTo } : void 0
      );
    },
    async submit() {
      const { email, password } = store.getState();
      if (!email.trim() || !email.includes("@")) {
        const message = "Please enter a valid email address.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      if (!password) {
        const message = "Please enter your password.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      store.setState({ status: "submitting", error: null });
      const res = await client.signIn({ email: email.trim(), password });
      if (res.error) {
        store.setState({ status: "error", error: res.error.message });
        options.onError?.(res.error.message);
        return null;
      }
      store.setState({ status: "success", error: null, result: res.data });
      options.onSuccess?.(res.data);
      return res.data;
    }
  };
}
function createSignUpController(client, options = {}) {
  const minLength = options.minPasswordLength ?? 12;
  const store = createControllerStore({
    name: "",
    email: "",
    password: "",
    strength: evaluatePasswordStrength("", minLength),
    status: "idle",
    error: null,
    requiresEmailVerification: false,
    result: null
  });
  return {
    getState: store.getState,
    subscribe: store.subscribe,
    setName(name) {
      store.setState({ name, error: null });
    },
    setEmail(email) {
      store.setState({ email, error: null });
    },
    setPassword(password) {
      store.setState({
        password,
        strength: evaluatePasswordStrength(password, minLength),
        error: null
      });
    },
    async submit() {
      const { name, email, password, strength } = store.getState();
      if (options.requireName && !name.trim()) {
        const message = "Please enter your full name.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      if (!email.trim() || !email.includes("@")) {
        const message = "Please enter a valid email address.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      if (!strength.meetsMinimum) {
        const message = `Password must be at least ${minLength} characters.`;
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      store.setState({ status: "submitting", error: null });
      const res = await client.signUp({
        email: email.trim(),
        password,
        ...name.trim() ? { name: name.trim() } : {},
        ...options.redirectTo !== void 0 ? { redirectTo: options.redirectTo } : {}
      });
      if (res.error) {
        store.setState({ status: "error", error: res.error.message });
        options.onError?.(res.error.message);
        return null;
      }
      store.setState({
        status: "success",
        error: null,
        requiresEmailVerification: res.data.requiresEmailVerification,
        result: res.data
      });
      options.onSuccess?.(res.data);
      return res.data;
    }
  };
}
function createMagicLinkController(client, options = {}) {
  const store = createControllerStore({
    email: "",
    token: options.initialToken ?? "",
    linkSent: false,
    verified: false,
    status: "idle",
    error: null
  });
  return {
    getState: store.getState,
    subscribe: store.subscribe,
    setEmail(email) {
      store.setState({ email, error: null });
    },
    setToken(token) {
      store.setState({ token, error: null });
    },
    async requestLink() {
      const { email } = store.getState();
      if (!email.trim() || !email.includes("@")) {
        const message = "Please enter a valid email address.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return false;
      }
      store.setState({ status: "submitting", error: null });
      const res = await client.magicLink.request({
        email: email.trim(),
        ...options.redirectTo !== void 0 ? { redirectTo: options.redirectTo } : {}
      });
      if (res.error) {
        store.setState({ status: "error", error: res.error.message });
        options.onError?.(res.error.message);
        return false;
      }
      store.setState({ status: "success", linkSent: true, error: null });
      options.onLinkSent?.(email.trim());
      return true;
    },
    async verifyToken(explicitToken) {
      const token = (explicitToken ?? store.getState().token).trim();
      if (!token) {
        const message = "Verification token is required.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      store.setState({ status: "submitting", error: null });
      const res = await client.magicLink.verify({ token });
      if (res.error) {
        store.setState({ status: "error", error: res.error.message });
        options.onError?.(res.error.message);
        return null;
      }
      store.setState({ status: "success", verified: true, error: null });
      options.onVerified?.(res.data);
      return res.data;
    }
  };
}
function createOtpController(client, options = {}) {
  const digits = options.digits ?? 6;
  const store = createControllerStore({
    channel: options.channel ?? "email",
    target: "",
    code: "",
    step: "request",
    status: "idle",
    error: null
  });
  return {
    getState: store.getState,
    subscribe: store.subscribe,
    setChannel(channel) {
      store.setState({ channel, step: "request", code: "", error: null });
    },
    setTarget(target) {
      store.setState({ target, error: null });
    },
    setCode(code) {
      store.setState({ code: code.replace(/\s+/g, ""), error: null });
    },
    resetToRequest() {
      store.setState({ step: "request", code: "", status: "idle", error: null });
    },
    async sendCode() {
      const { channel, target } = store.getState();
      const trimmed = target.trim();
      if (channel === "email" && (!trimmed || !trimmed.includes("@"))) {
        const message = "Please enter a valid email address.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return false;
      }
      if (channel === "phone" && !/^\+[1-9]\d{6,14}$/.test(trimmed)) {
        const message = "Please enter a valid E.164 phone number (e.g. +14155552671).";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return false;
      }
      store.setState({ status: "submitting", error: null });
      const res = channel === "email" ? await client.otp.sendEmail({
        email: trimmed,
        ...options.purpose !== void 0 ? { purpose: options.purpose } : {}
      }) : await client.otp.sendPhone({
        phone: trimmed,
        ...options.purpose !== void 0 ? { purpose: options.purpose } : {}
      });
      if (res.error) {
        store.setState({ status: "error", error: res.error.message });
        options.onError?.(res.error.message);
        return false;
      }
      store.setState({ status: "idle", step: "verify", error: null });
      return true;
    },
    async verifyCode() {
      const { channel, target, code } = store.getState();
      if (code.length < digits) {
        const message = `Please enter the ${digits}-digit verification code.`;
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      store.setState({ status: "submitting", error: null });
      const res = channel === "email" ? await client.otp.verifyEmail({
        email: target.trim(),
        code,
        ...options.purpose !== void 0 ? { purpose: options.purpose } : {}
      }) : await client.otp.verifyPhone({
        phone: target.trim(),
        code,
        ...options.purpose !== void 0 ? { purpose: options.purpose } : {}
      });
      if (res.error) {
        store.setState({ status: "error", error: res.error.message });
        options.onError?.(res.error.message);
        return null;
      }
      store.setState({ status: "success", step: "verified", error: null });
      options.onVerified?.(res.data);
      return res.data;
    }
  };
}
function createTwoFactorController(client, options) {
  const store = createControllerStore({
    mode: "totp",
    code: "",
    status: "idle",
    error: null
  });
  return {
    getState: store.getState,
    subscribe: store.subscribe,
    setMode(mode) {
      store.setState({ mode, code: "", status: "idle", error: null });
    },
    setCode(code) {
      store.setState({ code: code.trim(), error: null });
    },
    async submit() {
      const { mode, code } = store.getState();
      if (!options.challengeToken) {
        const message = "Missing two-factor challenge token.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      if (mode === "totp" && !/^\d{6}$/.test(code)) {
        const message = "Enter the 6-digit code from your authenticator app.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      if (mode === "backup" && code.length < 6) {
        const message = "Enter one of your backup recovery codes.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      store.setState({ status: "submitting", error: null });
      const res = await client.twoFactor.verify({
        challengeToken: options.challengeToken,
        code
      });
      if (res.error) {
        store.setState({ status: "error", error: res.error.message });
        options.onError?.(res.error.message);
        return null;
      }
      store.setState({ status: "success", error: null });
      options.onVerified?.(res.data);
      return res.data;
    }
  };
}
function createPasskeyController(client, options = {}) {
  const store = createControllerStore({
    status: "idle",
    error: null,
    passkeys: []
  });
  return {
    getState: store.getState,
    subscribe: store.subscribe,
    async loadPasskeys() {
      const res = await client.passkey.list();
      if (!res.error) {
        store.setState({ passkeys: res.data.passkeys });
      }
      return res;
    },
    async authenticate(email) {
      store.setState({ status: "submitting", error: null });
      const optRes = await client.passkey.getAuthenticationOptions(
        email !== void 0 && email.trim() ? { email: email.trim() } : void 0
      );
      if (optRes.error) {
        store.setState({ status: "error", error: optRes.error.message });
        options.onError?.(optRes.error.message);
        return null;
      }
      const runner = options.webAuthnRunner?.authenticate;
      if (!runner) {
        const message = "Browser WebAuthn runner not configured or navigator.credentials is unavailable.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      let assertion;
      try {
        assertion = await runner(optRes.data);
      } catch (err) {
        const message = err instanceof Error ? err.message : "Passkey authentication cancelled.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      const verifyRes = await client.passkey.verifyAuthentication({
        ...assertion,
        challengeId: assertion.challengeId ?? optRes.data.challengeId
      });
      if (verifyRes.error) {
        store.setState({ status: "error", error: verifyRes.error.message });
        options.onError?.(verifyRes.error.message);
        return null;
      }
      store.setState({ status: "success", error: null });
      await client.getSession();
      options.onSuccess?.(verifyRes.data);
      return verifyRes.data;
    },
    async enroll(deviceName) {
      store.setState({ status: "submitting", error: null });
      const optRes = await client.passkey.getRegistrationOptions();
      if (optRes.error) {
        store.setState({ status: "error", error: optRes.error.message });
        options.onError?.(optRes.error.message);
        return null;
      }
      const runner = options.webAuthnRunner?.register;
      if (!runner) {
        const message = "Browser WebAuthn runner not configured or navigator.credentials is unavailable.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      let credential;
      try {
        credential = await runner(optRes.data);
      } catch (err) {
        const message = err instanceof Error ? err.message : "Passkey registration cancelled.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      const verifyRes = await client.passkey.verifyRegistration({
        ...credential,
        challengeId: credential.challengeId ?? optRes.data.challengeId,
        ...deviceName ? { deviceName } : {}
      });
      if (verifyRes.error) {
        store.setState({ status: "error", error: verifyRes.error.message });
        options.onError?.(verifyRes.error.message);
        return null;
      }
      store.setState({ status: "success", error: null });
      const listRes = await client.passkey.list();
      if (!listRes.error) {
        store.setState({ passkeys: listRes.data.passkeys });
      }
      options.onSuccess?.(verifyRes.data);
      return verifyRes.data;
    }
  };
}
function createOrganizationSwitcherController(client, options = {}) {
  const initialOrgs = options.initialOrganizations ?? [];
  const initialActiveId = options.initialActiveOrganizationId !== void 0 ? options.initialActiveOrganizationId : initialOrgs[0]?.id ?? null;
  const store = createControllerStore({
    organizations: initialOrgs,
    activeOrganizationId: initialActiveId,
    activeOrganization: initialActiveId !== null ? initialOrgs.find((o) => o.id === initialActiveId) ?? null : null,
    newOrgName: "",
    status: "idle",
    error: null
  });
  return {
    getState: store.getState,
    subscribe: store.subscribe,
    setNewOrgName(newOrgName) {
      store.setState({ newOrgName, error: null });
    },
    selectOrganization(organizationId) {
      const { organizations } = store.getState();
      const match = organizationId !== null ? organizations.find((o) => o.id === organizationId) ?? null : null;
      store.setState({
        activeOrganizationId: organizationId,
        activeOrganization: match,
        error: null
      });
      options.onSwitch?.(match);
    },
    async refresh() {
      store.setState({ status: "submitting", error: null });
      const res = await client.rbac.listOrganizations();
      if (res.error) {
        store.setState({ status: "error", error: res.error.message });
        options.onError?.(res.error.message);
        return store.getState().organizations;
      }
      const normalized = res.data.organizations.map(import_react.normalizeOrganizationRecord);
      const currentActiveId = store.getState().activeOrganizationId;
      const nextActiveId = currentActiveId && normalized.some((o) => o.id === currentActiveId) ? currentActiveId : normalized[0]?.id ?? null;
      const nextActive = nextActiveId !== null ? normalized.find((o) => o.id === nextActiveId) ?? null : null;
      store.setState({
        organizations: normalized,
        activeOrganizationId: nextActiveId,
        activeOrganization: nextActive,
        status: "success",
        error: null
      });
      return normalized;
    },
    async createOrganization(explicitName) {
      const name = (explicitName ?? store.getState().newOrgName).trim();
      if (name.length < 2) {
        const message = "Workspace name must be at least 2 characters.";
        store.setState({ status: "error", error: message });
        options.onError?.(message);
        return null;
      }
      const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
      store.setState({ status: "submitting", error: null });
      const res = await client.rbac.createOrganization({ name, slug });
      if (res.error) {
        store.setState({ status: "error", error: res.error.message });
        options.onError?.(res.error.message);
        return null;
      }
      const rawOrg = res.data.organization && typeof res.data.organization === "object" ? res.data.organization : res.data;
      const created = (0, import_react.normalizeOrganizationRecord)(rawOrg);
      const merged = created.id ? [...store.getState().organizations.filter((o) => o.id !== created.id), created] : store.getState().organizations;
      store.setState({
        organizations: merged,
        activeOrganizationId: created.id || store.getState().activeOrganizationId,
        activeOrganization: created.id ? created : store.getState().activeOrganization,
        newOrgName: "",
        status: "success",
        error: null
      });
      if (created.id) {
        options.onCreate?.(created);
        options.onSwitch?.(created);
      }
      return created;
    }
  };
}

// src/components/AuthView.tsx
var import_react8 = require("react");

// src/utils.ts
var import_react2 = require("react");
var import_react3 = require("@sea-auth/react");
function useResolvedSeaAuthClient(explicitClient) {
  const ctx = (0, import_react3.useOptionalSeaAuthContext)();
  const resolved = explicitClient ?? ctx?.client;
  if (!resolved) {
    throw new Error(
      "Sea Auth UI components require either a `client` prop or an ancestor `<SeaAuthProvider client={...}>`."
    );
  }
  return resolved;
}
function useControllerState(controller) {
  return (0, import_react2.useSyncExternalStore)(
    controller.subscribe,
    controller.getState,
    controller.getState
  );
}
function cx(unstyled, defaultClass, customClass, extraClass) {
  const parts = [];
  if (!unstyled && defaultClass) {
    parts.push(defaultClass);
  }
  if (customClass) {
    parts.push(customClass);
  }
  if (extraClass) {
    parts.push(extraClass);
  }
  return parts.length > 0 ? parts.join(" ") : void 0;
}
var UI_TOKENS = {
  card: "w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 text-slate-900 dark:text-slate-100",
  header: "space-y-1.5 mb-5",
  title: "text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100",
  description: "text-sm text-slate-600 dark:text-slate-400",
  form: "space-y-4",
  field: "space-y-1.5",
  label: "block text-sm font-medium text-slate-700 dark:text-slate-300",
  input: "w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#176B87] dark:focus-visible:ring-[#70D6E8] focus-visible:border-[#176B87] disabled:opacity-60",
  primaryButton: "w-full inline-flex items-center justify-center rounded-lg bg-[#102D46] dark:bg-[#176B87] px-4 py-2.5 text-sm font-medium text-white hover:bg-[#174163] dark:hover:bg-[#1D82A3] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#176B87] focus-visible:ring-offset-2 disabled:opacity-60 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap",
  secondaryButton: "w-full inline-flex items-center justify-center rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#176B87] disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap",
  errorAlert: "rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/50 px-3.5 py-2.5 text-sm text-red-700 dark:text-red-300",
  statusBanner: "rounded-lg border border-teal-200 dark:border-teal-900/60 bg-teal-50 dark:bg-teal-950/40 px-3.5 py-2.5 text-sm text-teal-800 dark:text-teal-200"
};

// src/components/MagicLinkForm.tsx
var import_react4 = require("react");
var import_jsx_runtime = require("react/jsx-runtime");
function MagicLinkForm({
  client: explicitClient,
  title = "Sign in with a Magic Link",
  description = "We will send a single-use sign-in link to your email.",
  redirectTo,
  initialToken,
  onLinkSent,
  onVerified,
  onError,
  unstyled = false,
  className
}) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = (0, import_react4.useMemo)(
    () => createMagicLinkController(client, {
      ...initialToken !== void 0 ? { initialToken } : {},
      ...redirectTo !== void 0 ? { redirectTo } : {},
      ...onLinkSent ? { onLinkSent } : {},
      ...onVerified ? { onVerified } : {},
      ...onError ? { onError } : {}
    }),
    [client, initialToken, onError, onLinkSent, onVerified, redirectTo]
  );
  const state = useControllerState(controller);
  const headingId = (0, import_react4.useId)();
  const emailId = (0, import_react4.useId)();
  const tokenId = (0, import_react4.useId)();
  const errorId = (0, import_react4.useId)();
  const isPending = state.status === "submitting";
  const hasError = state.error !== null;
  const handleRequest = async (event) => {
    event.preventDefault();
    await controller.requestLink();
  };
  const handleVerify = async (event) => {
    event.preventDefault();
    await controller.verifyToken();
  };
  return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("section", { "aria-labelledby": headingId, className: cx(unstyled, UI_TOKENS.card, className), children: [
    /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { className: cx(unstyled, UI_TOKENS.header), children: [
      /* @__PURE__ */ (0, import_jsx_runtime.jsx)("h2", { id: headingId, className: cx(unstyled, UI_TOKENS.title), children: title }),
      description && /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", { className: cx(unstyled, UI_TOKENS.description), children: description })
    ] }),
    hasError && /* @__PURE__ */ (0, import_jsx_runtime.jsx)(
      "div",
      {
        id: errorId,
        role: "alert",
        "aria-live": "assertive",
        className: cx(unstyled, `${UI_TOKENS.errorAlert} mb-4`),
        children: state.error
      }
    ),
    state.verified && /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", { role: "status", "aria-live": "polite", className: cx(unstyled, `${UI_TOKENS.statusBanner} mb-4`), children: "Magic link verified. You are now signed in." }),
    state.linkSent && !state.verified && /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { role: "status", "aria-live": "polite", className: cx(unstyled, `${UI_TOKENS.statusBanner} mb-4`), children: [
      "If an account exists for ",
      state.email,
      ", a sign-in link has been sent."
    ] }),
    /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("form", { onSubmit: handleRequest, noValidate: true, className: cx(unstyled, UI_TOKENS.form), children: [
      /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field), children: [
        /* @__PURE__ */ (0, import_jsx_runtime.jsx)("label", { htmlFor: emailId, className: cx(unstyled, UI_TOKENS.label), children: "Email address" }),
        /* @__PURE__ */ (0, import_jsx_runtime.jsx)(
          "input",
          {
            id: emailId,
            name: "email",
            type: "email",
            autoComplete: "email",
            required: true,
            value: state.email,
            onChange: (e) => controller.setEmail(e.target.value),
            "aria-invalid": hasError,
            "aria-describedby": hasError ? errorId : void 0,
            disabled: isPending,
            placeholder: "ada@example.com",
            className: cx(unstyled, UI_TOKENS.input)
          }
        )
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime.jsx)(
        "button",
        {
          type: "submit",
          disabled: isPending,
          "aria-busy": isPending,
          className: cx(unstyled, UI_TOKENS.primaryButton),
          children: isPending ? "Sending link..." : "Send Magic Link"
        }
      )
    ] }),
    (state.linkSent || Boolean(state.token)) && !state.verified && /* @__PURE__ */ (0, import_jsx_runtime.jsxs)(
      "form",
      {
        onSubmit: handleVerify,
        noValidate: true,
        className: cx(unstyled, "mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3"),
        children: [
          /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field), children: [
            /* @__PURE__ */ (0, import_jsx_runtime.jsx)("label", { htmlFor: tokenId, className: cx(unstyled, UI_TOKENS.label), children: "Or paste verification token" }),
            /* @__PURE__ */ (0, import_jsx_runtime.jsx)(
              "input",
              {
                id: tokenId,
                name: "token",
                type: "text",
                value: state.token,
                onChange: (e) => controller.setToken(e.target.value),
                disabled: isPending,
                placeholder: "Paste single-use token",
                className: cx(unstyled, UI_TOKENS.input)
              }
            )
          ] }),
          /* @__PURE__ */ (0, import_jsx_runtime.jsx)(
            "button",
            {
              type: "submit",
              disabled: isPending,
              "aria-busy": isPending,
              className: cx(unstyled, UI_TOKENS.secondaryButton),
              children: "Verify Magic Link Token"
            }
          )
        ]
      }
    )
  ] });
}

// src/components/PasskeyComponents.tsx
var import_react5 = require("react");
var import_jsx_runtime2 = require("react/jsx-runtime");
function PasskeyButton({
  client: explicitClient,
  mode = "sign-in",
  email,
  deviceName,
  label,
  webAuthnRunner,
  onSuccess,
  onError,
  unstyled = false,
  className
}) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = (0, import_react5.useMemo)(
    () => createPasskeyController(client, {
      ...webAuthnRunner ? { webAuthnRunner } : {},
      ...onSuccess ? { onSuccess } : {},
      ...onError ? { onError } : {}
    }),
    [client, onError, onSuccess, webAuthnRunner]
  );
  const state = useControllerState(controller);
  const isPending = state.status === "submitting";
  const buttonText = label ?? (mode === "enroll" ? "Register New Passkey" : "Sign in with Passkey");
  const handleClick = async () => {
    if (mode === "enroll") {
      await controller.enroll(deviceName);
    } else {
      await controller.authenticate(email);
    }
  };
  return /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { className: cx(unstyled, "space-y-2", className), children: [
    /* @__PURE__ */ (0, import_jsx_runtime2.jsx)(
      "button",
      {
        type: "button",
        onClick: () => void handleClick(),
        disabled: isPending,
        "aria-busy": isPending,
        className: cx(unstyled, UI_TOKENS.secondaryButton),
        children: isPending ? "Waiting for passkey..." : buttonText
      }
    ),
    state.error && /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("p", { role: "alert", "aria-live": "assertive", className: cx(unstyled, UI_TOKENS.errorAlert), children: state.error })
  ] });
}
function PasskeyManager({
  client: explicitClient,
  webAuthnRunner,
  initialPasskeys = [],
  onEnrolled,
  unstyled = false,
  className
}) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const [deviceName, setDeviceName] = (0, import_react5.useState)("");
  const headingId = (0, import_react5.useId)();
  const deviceInputId = (0, import_react5.useId)();
  const controller = (0, import_react5.useMemo)(
    () => createPasskeyController(client, {
      ...webAuthnRunner ? { webAuthnRunner } : {},
      ...onEnrolled ? { onSuccess: onEnrolled } : {}
    }),
    [client, onEnrolled, webAuthnRunner]
  );
  const state = useControllerState(controller);
  const passkeys = state.passkeys.length > 0 ? state.passkeys : initialPasskeys;
  return /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("section", { "aria-labelledby": headingId, className: cx(unstyled, UI_TOKENS.card, className), children: [
    /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { className: cx(unstyled, UI_TOKENS.header), children: [
      /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("h2", { id: headingId, className: cx(unstyled, UI_TOKENS.title), children: "Passkeys (WebAuthn / FIDO2)" }),
      /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("p", { className: cx(unstyled, UI_TOKENS.description), children: "Enroll hardware keys, Touch ID, or Face ID for phishing-resistant sign-in." })
    ] }),
    /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { className: cx(unstyled, "space-y-4"), children: [
      /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field), children: [
        /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("label", { htmlFor: deviceInputId, className: cx(unstyled, UI_TOKENS.label), children: "Device label (optional)" }),
        /* @__PURE__ */ (0, import_jsx_runtime2.jsx)(
          "input",
          {
            id: deviceInputId,
            type: "text",
            value: deviceName,
            onChange: (e) => setDeviceName(e.target.value),
            placeholder: "MacBook Pro Touch ID",
            className: cx(unstyled, UI_TOKENS.input)
          }
        )
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime2.jsx)(
        PasskeyButton,
        {
          client,
          mode: "enroll",
          deviceName: deviceName.trim() || "Primary Passkey",
          ...webAuthnRunner ? { webAuthnRunner } : {},
          ...onEnrolled ? { onSuccess: onEnrolled } : {},
          unstyled
        }
      ),
      passkeys.length > 0 && /* @__PURE__ */ (0, import_jsx_runtime2.jsx)(
        "ul",
        {
          "aria-label": "Enrolled passkeys",
          className: cx(
            unstyled,
            "divide-y divide-slate-200 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800 pt-2"
          ),
          children: passkeys.map((pk, idx) => /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)(
            "li",
            {
              className: cx(unstyled, "py-2.5 flex items-center justify-between text-sm"),
              children: [
                /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("span", { className: cx(unstyled, "font-medium text-slate-900 dark:text-slate-100"), children: typeof pk.deviceName === "string" ? pk.deviceName : "Registered Passkey" }),
                /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("span", { className: cx(unstyled, "font-mono text-xs text-slate-500 dark:text-slate-400"), children: typeof pk.credentialId === "string" ? `${pk.credentialId.slice(0, 12)}...` : "FIDO2" })
              ]
            },
            typeof pk.id === "string" ? pk.id : String(idx)
          ))
        }
      )
    ] })
  ] });
}

// src/components/SignInForm.tsx
var import_react6 = require("react");
var import_jsx_runtime3 = require("react/jsx-runtime");
function formatProviderName(provider) {
  const normalized = provider.trim().toLowerCase();
  if (!normalized) return "Provider";
  if (normalized === "github") return "GitHub";
  if (normalized === "google") return "Google";
  if (normalized === "microsoft") return "Microsoft";
  if (normalized === "facebook") return "Facebook";
  return normalized.charAt(0).toUpperCase() + normalized.slice(1);
}
function SignInForm({
  client: explicitClient,
  title = "Sign in to your account",
  description = "Enter your credentials below to continue.",
  providers = [],
  redirectTo,
  showForgotPassword = false,
  onForgotPassword,
  onSuccess,
  onError,
  onOAuthRedirect,
  unstyled = false,
  className,
  classNames
}) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = (0, import_react6.useMemo)(
    () => createSignInController(client, {
      ...onSuccess ? { onSuccess } : {},
      ...onError ? { onError } : {}
    }),
    [client, onError, onSuccess]
  );
  const state = useControllerState(controller);
  const headingId = (0, import_react6.useId)();
  const emailId = (0, import_react6.useId)();
  const passwordId = (0, import_react6.useId)();
  const errorId = (0, import_react6.useId)();
  const isPending = state.status === "submitting";
  const hasError = state.error !== null;
  const handleSubmit = async (event) => {
    event.preventDefault();
    await controller.submit();
  };
  return /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)(
    "section",
    {
      "aria-labelledby": headingId,
      className: cx(unstyled, UI_TOKENS.card, classNames?.root, className),
      children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: cx(unstyled, UI_TOKENS.header, classNames?.header), children: [
          /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("h2", { id: headingId, className: cx(unstyled, UI_TOKENS.title, classNames?.title), children: title }),
          description && /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("p", { className: cx(unstyled, UI_TOKENS.description, classNames?.description), children: description })
        ] }),
        hasError && /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(
          "div",
          {
            id: errorId,
            role: "alert",
            "aria-live": "assertive",
            className: cx(unstyled, `${UI_TOKENS.errorAlert} mb-4`, classNames?.errorAlert),
            children: state.error
          }
        ),
        /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)(
          "form",
          {
            onSubmit: handleSubmit,
            noValidate: true,
            className: cx(unstyled, UI_TOKENS.form, classNames?.form),
            children: [
              /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field, classNames?.field), children: [
                /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("label", { htmlFor: emailId, className: cx(unstyled, UI_TOKENS.label, classNames?.label), children: "Email address" }),
                /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(
                  "input",
                  {
                    id: emailId,
                    name: "email",
                    type: "email",
                    autoComplete: "email",
                    required: true,
                    value: state.email,
                    onChange: (e) => controller.setEmail(e.target.value),
                    "aria-invalid": hasError,
                    "aria-describedby": hasError ? errorId : void 0,
                    disabled: isPending,
                    placeholder: "ada@example.com",
                    className: cx(unstyled, UI_TOKENS.input, classNames?.input)
                  }
                )
              ] }),
              /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field, classNames?.field), children: [
                /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: cx(unstyled, "flex items-center justify-between gap-2"), children: [
                  /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(
                    "label",
                    {
                      htmlFor: passwordId,
                      className: cx(unstyled, UI_TOKENS.label, classNames?.label),
                      children: "Password"
                    }
                  ),
                  showForgotPassword && onForgotPassword && /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(
                    "button",
                    {
                      type: "button",
                      onClick: onForgotPassword,
                      className: cx(
                        unstyled,
                        "text-xs font-medium text-[#176B87] dark:text-[#70D6E8] hover:underline cursor-pointer"
                      ),
                      children: "Forgot password?"
                    }
                  )
                ] }),
                /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(
                  "input",
                  {
                    id: passwordId,
                    name: "password",
                    type: "password",
                    autoComplete: "current-password",
                    required: true,
                    value: state.password,
                    onChange: (e) => controller.setPassword(e.target.value),
                    "aria-invalid": hasError,
                    "aria-describedby": hasError ? errorId : void 0,
                    disabled: isPending,
                    placeholder: "Enter your password",
                    className: cx(unstyled, UI_TOKENS.input, classNames?.input)
                  }
                )
              ] }),
              /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(
                "button",
                {
                  type: "submit",
                  disabled: isPending,
                  "aria-busy": isPending,
                  className: cx(unstyled, UI_TOKENS.primaryButton, classNames?.submitButton),
                  children: isPending ? "Signing in..." : "Sign In"
                }
              )
            ]
          }
        ),
        providers.length > 0 && /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: cx(unstyled, "mt-5 space-y-3"), children: [
          /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)(
            "div",
            {
              className: cx(
                unstyled,
                "relative flex items-center justify-center text-xs text-slate-500 dark:text-slate-400",
                classNames?.divider
              ),
              children: [
                /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: cx(unstyled, "w-full border-t border-slate-200 dark:border-slate-800") }),
                /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: cx(unstyled, "px-3 bg-white dark:bg-slate-900 shrink-0"), children: "Or continue with" }),
                /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: cx(unstyled, "w-full border-t border-slate-200 dark:border-slate-800") })
              ]
            }
          ),
          /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { className: cx(unstyled, "grid grid-cols-1 gap-2", classNames?.oauthList), children: providers.map((provider) => {
            const authUrl = controller.getOAuthUrl(provider, redirectTo);
            return /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)(
              "a",
              {
                href: authUrl,
                onClick: (e) => {
                  if (onOAuthRedirect) {
                    e.preventDefault();
                    onOAuthRedirect(authUrl, provider);
                  }
                },
                className: cx(unstyled, UI_TOKENS.secondaryButton, classNames?.oauthButton),
                children: [
                  "Continue with ",
                  formatProviderName(provider)
                ]
              },
              provider
            );
          }) })
        ] })
      ]
    }
  );
}

// src/components/SignUpForm.tsx
var import_react7 = require("react");
var import_jsx_runtime4 = require("react/jsx-runtime");
function SignUpForm({
  client: explicitClient,
  title = "Create an account",
  description = "Get started with your Sea Auth account.",
  requireName = false,
  redirectTo,
  minPasswordLength = 12,
  onSuccess,
  onError,
  unstyled = false,
  className,
  classNames
}) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = (0, import_react7.useMemo)(
    () => createSignUpController(client, {
      minPasswordLength,
      requireName,
      ...redirectTo !== void 0 ? { redirectTo } : {},
      ...onSuccess ? { onSuccess } : {},
      ...onError ? { onError } : {}
    }),
    [client, minPasswordLength, onError, onSuccess, redirectTo, requireName]
  );
  const state = useControllerState(controller);
  const headingId = (0, import_react7.useId)();
  const nameId = (0, import_react7.useId)();
  const emailId = (0, import_react7.useId)();
  const passwordId = (0, import_react7.useId)();
  const strengthId = (0, import_react7.useId)();
  const errorId = (0, import_react7.useId)();
  const isPending = state.status === "submitting";
  const hasError = state.error !== null;
  const handleSubmit = async (event) => {
    event.preventDefault();
    await controller.submit();
  };
  return /* @__PURE__ */ (0, import_jsx_runtime4.jsxs)(
    "section",
    {
      "aria-labelledby": headingId,
      className: cx(unstyled, UI_TOKENS.card, classNames?.root, className),
      children: [
        /* @__PURE__ */ (0, import_jsx_runtime4.jsxs)("div", { className: cx(unstyled, UI_TOKENS.header), children: [
          /* @__PURE__ */ (0, import_jsx_runtime4.jsx)("h2", { id: headingId, className: cx(unstyled, UI_TOKENS.title), children: title }),
          description && /* @__PURE__ */ (0, import_jsx_runtime4.jsx)("p", { className: cx(unstyled, UI_TOKENS.description), children: description })
        ] }),
        hasError && /* @__PURE__ */ (0, import_jsx_runtime4.jsx)(
          "div",
          {
            id: errorId,
            role: "alert",
            "aria-live": "assertive",
            className: cx(unstyled, `${UI_TOKENS.errorAlert} mb-4`, classNames?.errorAlert),
            children: state.error
          }
        ),
        state.status === "success" && /* @__PURE__ */ (0, import_jsx_runtime4.jsx)(
          "div",
          {
            role: "status",
            "aria-live": "polite",
            className: cx(unstyled, `${UI_TOKENS.statusBanner} mb-4`, classNames?.statusBanner),
            children: state.requiresEmailVerification ? "Account created. Please check your inbox to verify your email address." : "Account created and signed in."
          }
        ),
        /* @__PURE__ */ (0, import_jsx_runtime4.jsxs)(
          "form",
          {
            onSubmit: handleSubmit,
            noValidate: true,
            className: cx(unstyled, UI_TOKENS.form, classNames?.form),
            children: [
              /* @__PURE__ */ (0, import_jsx_runtime4.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field, classNames?.field), children: [
                /* @__PURE__ */ (0, import_jsx_runtime4.jsxs)("label", { htmlFor: nameId, className: cx(unstyled, UI_TOKENS.label, classNames?.label), children: [
                  "Full name ",
                  requireName ? "" : "(optional)"
                ] }),
                /* @__PURE__ */ (0, import_jsx_runtime4.jsx)(
                  "input",
                  {
                    id: nameId,
                    name: "name",
                    type: "text",
                    autoComplete: "name",
                    required: requireName,
                    value: state.name,
                    onChange: (e) => controller.setName(e.target.value),
                    disabled: isPending,
                    placeholder: "Ada Lovelace",
                    className: cx(unstyled, UI_TOKENS.input, classNames?.input)
                  }
                )
              ] }),
              /* @__PURE__ */ (0, import_jsx_runtime4.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field, classNames?.field), children: [
                /* @__PURE__ */ (0, import_jsx_runtime4.jsx)("label", { htmlFor: emailId, className: cx(unstyled, UI_TOKENS.label, classNames?.label), children: "Email address" }),
                /* @__PURE__ */ (0, import_jsx_runtime4.jsx)(
                  "input",
                  {
                    id: emailId,
                    name: "email",
                    type: "email",
                    autoComplete: "email",
                    required: true,
                    value: state.email,
                    onChange: (e) => controller.setEmail(e.target.value),
                    "aria-invalid": hasError,
                    "aria-describedby": hasError ? errorId : void 0,
                    disabled: isPending,
                    placeholder: "ada@example.com",
                    className: cx(unstyled, UI_TOKENS.input, classNames?.input)
                  }
                )
              ] }),
              /* @__PURE__ */ (0, import_jsx_runtime4.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field, classNames?.field), children: [
                /* @__PURE__ */ (0, import_jsx_runtime4.jsx)("label", { htmlFor: passwordId, className: cx(unstyled, UI_TOKENS.label, classNames?.label), children: "Password" }),
                /* @__PURE__ */ (0, import_jsx_runtime4.jsx)(
                  "input",
                  {
                    id: passwordId,
                    name: "password",
                    type: "password",
                    autoComplete: "new-password",
                    required: true,
                    value: state.password,
                    onChange: (e) => controller.setPassword(e.target.value),
                    "aria-invalid": hasError,
                    "aria-describedby": hasError ? `${strengthId} ${errorId}` : strengthId,
                    disabled: isPending,
                    placeholder: `At least ${minPasswordLength} characters`,
                    className: cx(unstyled, UI_TOKENS.input, classNames?.input)
                  }
                ),
                /* @__PURE__ */ (0, import_jsx_runtime4.jsxs)(
                  "p",
                  {
                    id: strengthId,
                    className: cx(
                      unstyled,
                      "text-xs text-slate-600 dark:text-slate-400",
                      classNames?.meter
                    ),
                    children: [
                      "Password strength: ",
                      state.strength.label
                    ]
                  }
                )
              ] }),
              /* @__PURE__ */ (0, import_jsx_runtime4.jsx)(
                "button",
                {
                  type: "submit",
                  disabled: isPending,
                  "aria-busy": isPending,
                  className: cx(unstyled, UI_TOKENS.primaryButton, classNames?.submitButton),
                  children: isPending ? "Creating account..." : "Create Account"
                }
              )
            ]
          }
        )
      ]
    }
  );
}

// src/components/AuthView.tsx
var import_jsx_runtime5 = require("react/jsx-runtime");
var TAB_LABELS = {
  "sign-in": "Sign In",
  "sign-up": "Sign Up",
  "magic-link": "Magic Link"
};
function AuthView({
  client: explicitClient,
  defaultTab = "sign-in",
  enabledTabs = ["sign-in", "sign-up", "magic-link"],
  providers = [],
  enablePasskey = false,
  redirectTo,
  onSignInSuccess,
  onSignUpSuccess,
  unstyled = false,
  className
}) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const [activeTab, setActiveTab] = (0, import_react8.useState)(defaultTab);
  const tabListLabelId = (0, import_react8.useId)();
  return /* @__PURE__ */ (0, import_jsx_runtime5.jsxs)("div", { className: cx(unstyled, UI_TOKENS.card, className), children: [
    /* @__PURE__ */ (0, import_jsx_runtime5.jsx)(
      "div",
      {
        role: "tablist",
        "aria-label": "Authentication methods",
        "aria-labelledby": tabListLabelId,
        className: cx(
          unstyled,
          "grid grid-cols-3 gap-1 p-1 mb-5 rounded-lg bg-slate-100 dark:bg-slate-800/80"
        ),
        children: enabledTabs.map((tab) => {
          const isSelected = activeTab === tab;
          return /* @__PURE__ */ (0, import_jsx_runtime5.jsx)(
            "button",
            {
              type: "button",
              role: "tab",
              "aria-selected": isSelected,
              onClick: () => setActiveTab(tab),
              className: cx(
                unstyled,
                `px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${isSelected ? "bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs" : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"}`
              ),
              children: TAB_LABELS[tab]
            },
            tab
          );
        })
      }
    ),
    activeTab === "sign-in" && /* @__PURE__ */ (0, import_jsx_runtime5.jsxs)("div", { role: "tabpanel", children: [
      /* @__PURE__ */ (0, import_jsx_runtime5.jsx)(
        SignInForm,
        {
          client,
          providers,
          ...redirectTo !== void 0 ? { redirectTo } : {},
          ...onSignInSuccess ? { onSuccess: onSignInSuccess } : {},
          unstyled,
          ...!unstyled ? { classNames: { root: "border-0 p-0 max-w-none" } } : {}
        }
      ),
      enablePasskey && /* @__PURE__ */ (0, import_jsx_runtime5.jsx)("div", { className: cx(unstyled, "mt-3"), children: /* @__PURE__ */ (0, import_jsx_runtime5.jsx)(PasskeyButton, { client, unstyled }) })
    ] }),
    activeTab === "sign-up" && /* @__PURE__ */ (0, import_jsx_runtime5.jsx)("div", { role: "tabpanel", children: /* @__PURE__ */ (0, import_jsx_runtime5.jsx)(
      SignUpForm,
      {
        client,
        ...redirectTo !== void 0 ? { redirectTo } : {},
        ...onSignUpSuccess ? { onSuccess: onSignUpSuccess } : {},
        unstyled,
        ...!unstyled ? { classNames: { root: "border-0 p-0 max-w-none" } } : {}
      }
    ) }),
    activeTab === "magic-link" && /* @__PURE__ */ (0, import_jsx_runtime5.jsx)("div", { role: "tabpanel", children: /* @__PURE__ */ (0, import_jsx_runtime5.jsx)(
      MagicLinkForm,
      {
        client,
        ...redirectTo !== void 0 ? { redirectTo } : {},
        ...onSignInSuccess ? { onVerified: onSignInSuccess } : {},
        unstyled,
        ...!unstyled ? { className: "border-0 p-0 max-w-none" } : {}
      }
    ) })
  ] });
}

// src/components/OrganizationSwitcher.tsx
var import_react9 = require("react");
var import_jsx_runtime6 = require("react/jsx-runtime");
function OrganizationSwitcher({
  client: explicitClient,
  initialOrganizations = [],
  initialActiveOrganizationId,
  allowCreate = true,
  onSwitch,
  onCreate,
  onError,
  unstyled = false,
  className
}) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = (0, import_react9.useMemo)(
    () => createOrganizationSwitcherController(client, {
      initialOrganizations,
      ...initialActiveOrganizationId !== void 0 ? { initialActiveOrganizationId } : {},
      ...onSwitch ? { onSwitch } : {},
      ...onCreate ? { onCreate } : {},
      ...onError ? { onError } : {}
    }),
    [client, initialActiveOrganizationId, initialOrganizations, onCreate, onError, onSwitch]
  );
  const state = useControllerState(controller);
  const headingId = (0, import_react9.useId)();
  const selectId = (0, import_react9.useId)();
  const createInputId = (0, import_react9.useId)();
  const errorId = (0, import_react9.useId)();
  const isPending = state.status === "submitting";
  const hasError = state.error !== null;
  const handleCreate = async (event) => {
    event.preventDefault();
    await controller.createOrganization();
  };
  return /* @__PURE__ */ (0, import_jsx_runtime6.jsxs)("section", { "aria-labelledby": headingId, className: cx(unstyled, UI_TOKENS.card, className), children: [
    /* @__PURE__ */ (0, import_jsx_runtime6.jsxs)("div", { className: cx(unstyled, UI_TOKENS.header), children: [
      /* @__PURE__ */ (0, import_jsx_runtime6.jsx)("h2", { id: headingId, className: cx(unstyled, UI_TOKENS.title), children: "Organization Workspace" }),
      /* @__PURE__ */ (0, import_jsx_runtime6.jsx)("p", { className: cx(unstyled, UI_TOKENS.description), children: "Switch active multi-tenant workspace or create a new organization." })
    ] }),
    hasError && /* @__PURE__ */ (0, import_jsx_runtime6.jsx)(
      "div",
      {
        id: errorId,
        role: "alert",
        "aria-live": "assertive",
        className: cx(unstyled, `${UI_TOKENS.errorAlert} mb-4`),
        children: state.error
      }
    ),
    /* @__PURE__ */ (0, import_jsx_runtime6.jsxs)("div", { className: cx(unstyled, "space-y-4"), children: [
      /* @__PURE__ */ (0, import_jsx_runtime6.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field), children: [
        /* @__PURE__ */ (0, import_jsx_runtime6.jsx)("label", { htmlFor: selectId, className: cx(unstyled, UI_TOKENS.label), children: "Active workspace" }),
        /* @__PURE__ */ (0, import_jsx_runtime6.jsx)(
          "select",
          {
            id: selectId,
            value: state.activeOrganizationId ?? "",
            onChange: (e) => controller.selectOrganization(e.target.value || null),
            "aria-describedby": hasError ? errorId : void 0,
            className: cx(unstyled, UI_TOKENS.input),
            children: state.organizations.length === 0 ? /* @__PURE__ */ (0, import_jsx_runtime6.jsx)("option", { value: "", children: "No organizations yet" }) : state.organizations.map((org) => /* @__PURE__ */ (0, import_jsx_runtime6.jsxs)("option", { value: org.id, children: [
              org.name,
              " (",
              org.roles.join(", ") || "member",
              ")"
            ] }, org.id))
          }
        )
      ] }),
      state.activeOrganization && /* @__PURE__ */ (0, import_jsx_runtime6.jsxs)("p", { className: cx(unstyled, "text-xs font-mono text-slate-600 dark:text-slate-400"), children: [
        "Tenant slug: ",
        state.activeOrganization.slug,
        " \xB7 Roles:",
        " ",
        state.activeOrganization.roles.join(", ") || "member"
      ] }),
      allowCreate && /* @__PURE__ */ (0, import_jsx_runtime6.jsxs)(
        "form",
        {
          onSubmit: handleCreate,
          noValidate: true,
          className: cx(
            unstyled,
            "pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3"
          ),
          children: [
            /* @__PURE__ */ (0, import_jsx_runtime6.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field), children: [
              /* @__PURE__ */ (0, import_jsx_runtime6.jsx)("label", { htmlFor: createInputId, className: cx(unstyled, UI_TOKENS.label), children: "New organization name" }),
              /* @__PURE__ */ (0, import_jsx_runtime6.jsx)(
                "input",
                {
                  id: createInputId,
                  type: "text",
                  value: state.newOrgName,
                  onChange: (e) => controller.setNewOrgName(e.target.value),
                  disabled: isPending,
                  placeholder: "Acme Engineering",
                  className: cx(unstyled, UI_TOKENS.input)
                }
              )
            ] }),
            /* @__PURE__ */ (0, import_jsx_runtime6.jsx)(
              "button",
              {
                type: "submit",
                disabled: isPending,
                "aria-busy": isPending,
                className: cx(unstyled, UI_TOKENS.secondaryButton),
                children: isPending ? "Creating workspace..." : "Create Organization"
              }
            )
          ]
        }
      )
    ] })
  ] });
}

// src/components/OtpVerificationForm.tsx
var import_react10 = require("react");
var import_jsx_runtime7 = require("react/jsx-runtime");
function OtpVerificationForm({
  client: explicitClient,
  channel = "email",
  purpose = "sign-in",
  digits = 6,
  title = "One-Time Passcode",
  description = "Request and verify a temporary security code.",
  onVerified,
  onError,
  unstyled = false,
  className
}) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = (0, import_react10.useMemo)(
    () => createOtpController(client, {
      channel,
      purpose,
      digits,
      ...onVerified ? { onVerified } : {},
      ...onError ? { onError } : {}
    }),
    [channel, client, digits, onError, onVerified, purpose]
  );
  const state = useControllerState(controller);
  const headingId = (0, import_react10.useId)();
  const targetId = (0, import_react10.useId)();
  const codeId = (0, import_react10.useId)();
  const errorId = (0, import_react10.useId)();
  const isPending = state.status === "submitting";
  const hasError = state.error !== null;
  const handleSend = async (event) => {
    event.preventDefault();
    await controller.sendCode();
  };
  const handleVerify = async (event) => {
    event.preventDefault();
    await controller.verifyCode();
  };
  return /* @__PURE__ */ (0, import_jsx_runtime7.jsxs)("section", { "aria-labelledby": headingId, className: cx(unstyled, UI_TOKENS.card, className), children: [
    /* @__PURE__ */ (0, import_jsx_runtime7.jsxs)("div", { className: cx(unstyled, UI_TOKENS.header), children: [
      /* @__PURE__ */ (0, import_jsx_runtime7.jsx)("h2", { id: headingId, className: cx(unstyled, UI_TOKENS.title), children: title }),
      description && /* @__PURE__ */ (0, import_jsx_runtime7.jsx)("p", { className: cx(unstyled, UI_TOKENS.description), children: description })
    ] }),
    hasError && /* @__PURE__ */ (0, import_jsx_runtime7.jsx)(
      "div",
      {
        id: errorId,
        role: "alert",
        "aria-live": "assertive",
        className: cx(unstyled, `${UI_TOKENS.errorAlert} mb-4`),
        children: state.error
      }
    ),
    state.step === "verified" && /* @__PURE__ */ (0, import_jsx_runtime7.jsx)("div", { role: "status", "aria-live": "polite", className: cx(unstyled, `${UI_TOKENS.statusBanner} mb-4`), children: "Verification code accepted." }),
    state.step === "request" ? /* @__PURE__ */ (0, import_jsx_runtime7.jsxs)("form", { onSubmit: handleSend, noValidate: true, className: cx(unstyled, UI_TOKENS.form), children: [
      /* @__PURE__ */ (0, import_jsx_runtime7.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field), children: [
        /* @__PURE__ */ (0, import_jsx_runtime7.jsx)("label", { htmlFor: targetId, className: cx(unstyled, UI_TOKENS.label), children: state.channel === "email" ? "Email address" : "Phone number (E.164)" }),
        /* @__PURE__ */ (0, import_jsx_runtime7.jsx)(
          "input",
          {
            id: targetId,
            name: "target",
            type: state.channel === "email" ? "email" : "tel",
            autoComplete: state.channel === "email" ? "email" : "tel",
            required: true,
            value: state.target,
            onChange: (e) => controller.setTarget(e.target.value),
            "aria-invalid": hasError,
            "aria-describedby": hasError ? errorId : void 0,
            disabled: isPending,
            placeholder: state.channel === "email" ? "ada@example.com" : "+14155552671",
            className: cx(unstyled, UI_TOKENS.input)
          }
        )
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime7.jsx)(
        "button",
        {
          type: "submit",
          disabled: isPending,
          "aria-busy": isPending,
          className: cx(unstyled, UI_TOKENS.primaryButton),
          children: isPending ? "Sending code..." : "Send Verification Code"
        }
      )
    ] }) : /* @__PURE__ */ (0, import_jsx_runtime7.jsxs)("form", { onSubmit: handleVerify, noValidate: true, className: cx(unstyled, UI_TOKENS.form), children: [
      /* @__PURE__ */ (0, import_jsx_runtime7.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field), children: [
        /* @__PURE__ */ (0, import_jsx_runtime7.jsxs)("label", { htmlFor: codeId, className: cx(unstyled, UI_TOKENS.label), children: [
          digits,
          "-digit code sent to ",
          state.target
        ] }),
        /* @__PURE__ */ (0, import_jsx_runtime7.jsx)(
          "input",
          {
            id: codeId,
            name: "otp",
            type: "text",
            inputMode: "numeric",
            autoComplete: "one-time-code",
            maxLength: digits,
            required: true,
            value: state.code,
            onChange: (e) => controller.setCode(e.target.value),
            "aria-invalid": hasError,
            "aria-describedby": hasError ? errorId : void 0,
            disabled: isPending || state.step === "verified",
            placeholder: "0".repeat(digits),
            className: cx(unstyled, `${UI_TOKENS.input} font-mono tracking-widest`)
          }
        )
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime7.jsxs)("div", { className: cx(unstyled, "space-y-2"), children: [
        /* @__PURE__ */ (0, import_jsx_runtime7.jsx)(
          "button",
          {
            type: "submit",
            disabled: isPending || state.step === "verified",
            "aria-busy": isPending,
            className: cx(unstyled, UI_TOKENS.primaryButton),
            children: isPending ? "Verifying..." : "Verify Code"
          }
        ),
        state.step !== "verified" && /* @__PURE__ */ (0, import_jsx_runtime7.jsxs)(
          "button",
          {
            type: "button",
            onClick: () => controller.resetToRequest(),
            className: cx(unstyled, UI_TOKENS.secondaryButton),
            children: [
              "Use a different ",
              state.channel === "email" ? "email" : "phone number"
            ]
          }
        )
      ] })
    ] })
  ] });
}

// src/components/TwoFactorChallenge.tsx
var import_react11 = require("react");
var import_jsx_runtime8 = require("react/jsx-runtime");
function TwoFactorChallenge({
  client: explicitClient,
  challengeToken,
  title = "Two-Factor Authentication",
  description = "Enter the 6-digit code from your authenticator app.",
  allowBackupCode = true,
  onVerified,
  onError,
  unstyled = false,
  className
}) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = (0, import_react11.useMemo)(
    () => createTwoFactorController(client, {
      challengeToken,
      ...onVerified ? { onVerified } : {},
      ...onError ? { onError } : {}
    }),
    [challengeToken, client, onError, onVerified]
  );
  const state = useControllerState(controller);
  const headingId = (0, import_react11.useId)();
  const codeId = (0, import_react11.useId)();
  const errorId = (0, import_react11.useId)();
  const isPending = state.status === "submitting";
  const hasError = state.error !== null;
  const handleSubmit = async (event) => {
    event.preventDefault();
    await controller.submit();
  };
  return /* @__PURE__ */ (0, import_jsx_runtime8.jsxs)("section", { "aria-labelledby": headingId, className: cx(unstyled, UI_TOKENS.card, className), children: [
    /* @__PURE__ */ (0, import_jsx_runtime8.jsxs)("div", { className: cx(unstyled, UI_TOKENS.header), children: [
      /* @__PURE__ */ (0, import_jsx_runtime8.jsx)("h2", { id: headingId, className: cx(unstyled, UI_TOKENS.title), children: title }),
      /* @__PURE__ */ (0, import_jsx_runtime8.jsx)("p", { className: cx(unstyled, UI_TOKENS.description), children: state.mode === "totp" ? description : "Enter one of your single-use backup recovery codes." })
    ] }),
    hasError && /* @__PURE__ */ (0, import_jsx_runtime8.jsx)(
      "div",
      {
        id: errorId,
        role: "alert",
        "aria-live": "assertive",
        className: cx(unstyled, `${UI_TOKENS.errorAlert} mb-4`),
        children: state.error
      }
    ),
    state.status === "success" && /* @__PURE__ */ (0, import_jsx_runtime8.jsx)("div", { role: "status", "aria-live": "polite", className: cx(unstyled, `${UI_TOKENS.statusBanner} mb-4`), children: "Two-factor authentication verified." }),
    /* @__PURE__ */ (0, import_jsx_runtime8.jsxs)("form", { onSubmit: handleSubmit, noValidate: true, className: cx(unstyled, UI_TOKENS.form), children: [
      /* @__PURE__ */ (0, import_jsx_runtime8.jsxs)("div", { className: cx(unstyled, UI_TOKENS.field), children: [
        /* @__PURE__ */ (0, import_jsx_runtime8.jsx)("label", { htmlFor: codeId, className: cx(unstyled, UI_TOKENS.label), children: state.mode === "totp" ? "Authenticator code" : "Backup recovery code" }),
        /* @__PURE__ */ (0, import_jsx_runtime8.jsx)(
          "input",
          {
            id: codeId,
            name: "code",
            type: "text",
            inputMode: state.mode === "totp" ? "numeric" : "text",
            autoComplete: "one-time-code",
            maxLength: state.mode === "totp" ? 6 : 32,
            required: true,
            value: state.code,
            onChange: (e) => controller.setCode(e.target.value),
            "aria-invalid": hasError,
            "aria-describedby": hasError ? errorId : void 0,
            disabled: isPending || state.status === "success",
            placeholder: state.mode === "totp" ? "123456" : "ABCD-EFGH",
            className: cx(unstyled, `${UI_TOKENS.input} font-mono tracking-widest`)
          }
        )
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime8.jsx)(
        "button",
        {
          type: "submit",
          disabled: isPending || state.status === "success",
          "aria-busy": isPending,
          className: cx(unstyled, UI_TOKENS.primaryButton),
          children: isPending ? "Verifying..." : "Verify Challenge"
        }
      ),
      allowBackupCode && /* @__PURE__ */ (0, import_jsx_runtime8.jsx)(
        "button",
        {
          type: "button",
          onClick: () => controller.setMode(state.mode === "totp" ? "backup" : "totp"),
          className: cx(unstyled, UI_TOKENS.secondaryButton),
          children: state.mode === "totp" ? "Use a backup recovery code" : "Use 6-digit authenticator code"
        }
      )
    ] })
  ] });
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  AuthView,
  MagicLinkForm,
  OrganizationSwitcher,
  OtpVerificationForm,
  PasskeyButton,
  PasskeyManager,
  SignInForm,
  SignUpForm,
  TwoFactorChallenge,
  createMagicLinkController,
  createOrganizationSwitcherController,
  createOtpController,
  createPasskeyController,
  createSignInController,
  createSignUpController,
  createTwoFactorController,
  evaluatePasswordStrength
});
//# sourceMappingURL=index.cjs.map
