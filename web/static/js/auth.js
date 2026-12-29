/*
 * Larcombe authentication helpers (G2).
 *
 * One external script, loaded with `defer` on every page. It owns the WebAuthn
 * passkey ceremonies, the JSON fetch calls (with the CSRF token from the meta
 * tag), the TOTP/recovery-code forms and the one-time display of recovery
 * codes. No inline script or event-handler attributes are used anywhere, so
 * the CSP `script-src 'self'` stays intact.
 */
(function () {
  "use strict";

  var RECOVERY_STORAGE_KEY = "lc:recovery-codes";

  var MESSAGES = {
    generic: "Something went wrong. Try again.",
    email_required: "Enter your work email first.",
    totp_format: "Enter the 6-digit code from your authenticator app.",
    recovery_required: "Enter a recovery code.",
    login_failed: "That did not work. Check your details and try again.",
    passkey_failed: "That passkey did not work. Try again or use another sign-in method.",
    totp_failed: "That code did not work. Check your authenticator app and try again.",
    recovery_failed: "That recovery code did not work. Check it and try again.",
    login_locked: "Too many attempts. Wait a few minutes and try again.",
    tenant_required:
      "This account belongs to more than one workspace. Enter your workspace slug and try again.",
    csrf_failed: "Your page has expired. Reload and try again.",
    bad_origin: "Your page has expired. Reload and try again.",
    step_up_required: "Confirm your identity again to continue.",
    cancelled: "The passkey prompt was closed or timed out. Try again.",
    insecure_context: "Passkeys need a secure connection (HTTPS or localhost).",
    not_supported: "This browser does not support passkeys."
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function all(selector) {
    return Array.prototype.slice.call(document.querySelectorAll(selector));
  }

  function csrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function homeUrl() {
    var dataset = document.body ? document.body.dataset : null;
    return (dataset && dataset.lcHomeUrl) || "/";
  }

  function makeError(code) {
    var error = new Error(code);
    error.code = code;
    return error;
  }

  function codeOf(error) {
    if (error && typeof error.code === "string" && MESSAGES[error.code]) {
      return error.code;
    }
    return "generic";
  }

  function credentialError(error) {
    if (error && typeof error.code === "string" && MESSAGES[error.code]) {
      return error;
    }
    var name = error && error.name;
    if (name === "NotAllowedError" || name === "AbortError") {
      return makeError("cancelled");
    }
    if (name === "SecurityError") {
      return makeError("insecure_context");
    }
    if (name === "NotSupportedError") {
      return makeError("not_supported");
    }
    return makeError("passkey_failed");
  }

  function clearError() {
    all("[data-lc-error]").forEach(function (node) {
      node.textContent = "";
      node.hidden = true;
    });
  }

  function showError(code) {
    var message = MESSAGES[code] || MESSAGES.generic;
    var node = document.querySelector("[data-lc-error]");
    if (!node) {
      return;
    }
    node.textContent = message;
    node.hidden = false;
    if (typeof node.scrollIntoView === "function") {
      node.scrollIntoView({ block: "nearest" });
    }
  }

  function setBusy(button, busy) {
    if (!button) {
      return;
    }
    if (busy) {
      button.setAttribute("aria-busy", "true");
      button.disabled = true;
    } else {
      button.removeAttribute("aria-busy");
      button.disabled = false;
    }
  }

  function postJson(url, payload) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-CSRF-Token": csrfToken()
      },
      body: JSON.stringify(payload || {})
    }).then(function (response) {
      return response.text().then(function (text) {
        var data = {};
        if (text) {
          try {
            data = JSON.parse(text);
          } catch (parseError) {
            data = {};
          }
        }
        if (!response.ok) {
          throw makeError(data && typeof data.error === "string" ? data.error : "generic");
        }
        return data;
      });
    });
  }

  /* base64url <-> ArrayBuffer helpers (WebAuthn JSON uses base64url). */
  function b64urlToBytes(value) {
    var padded = String(value).replace(/-/g, "+").replace(/_/g, "/");
    while (padded.length % 4) {
      padded += "=";
    }
    var binary = atob(padded);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function bytesToB64url(value) {
    var bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
    var binary = "";
    for (var i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function decodeCreationOptions(publicKey) {
    var options = Object.assign({}, publicKey);
    options.challenge = b64urlToBytes(publicKey.challenge);
    options.user = Object.assign({}, publicKey.user, {
      id: b64urlToBytes(publicKey.user.id)
    });
    if (Array.isArray(publicKey.excludeCredentials)) {
      options.excludeCredentials = publicKey.excludeCredentials.map(function (item) {
        return Object.assign({}, item, { id: b64urlToBytes(item.id) });
      });
    }
    return options;
  }

  function decodeRequestOptions(publicKey) {
    var options = Object.assign({}, publicKey);
    options.challenge = b64urlToBytes(publicKey.challenge);
    if (Array.isArray(publicKey.allowCredentials)) {
      options.allowCredentials = publicKey.allowCredentials.map(function (item) {
        return Object.assign({}, item, { id: b64urlToBytes(item.id) });
      });
    }
    return options;
  }

  function serializeAttestation(credential) {
    var response = {
      clientDataJSON: bytesToB64url(credential.response.clientDataJSON),
      attestationObject: bytesToB64url(credential.response.attestationObject)
    };
    if (typeof credential.response.getTransports === "function") {
      var transports = credential.response.getTransports();
      if (Array.isArray(transports)) {
        response.transports = transports;
      }
    }
    return {
      id: credential.id,
      rawId: bytesToB64url(credential.rawId),
      type: credential.type,
      response: response,
      clientExtensionResults:
        typeof credential.getClientExtensionResults === "function"
          ? credential.getClientExtensionResults()
          : {}
    };
  }

  function serializeAssertion(credential) {
    var response = {
      clientDataJSON: bytesToB64url(credential.response.clientDataJSON),
      authenticatorData: bytesToB64url(credential.response.authenticatorData),
      signature: bytesToB64url(credential.response.signature)
    };
    if (credential.response.userHandle) {
      response.userHandle = bytesToB64url(credential.response.userHandle);
    }
    return {
      id: credential.id,
      rawId: bytesToB64url(credential.rawId),
      type: credential.type,
      response: response,
      clientExtensionResults:
        typeof credential.getClientExtensionResults === "function"
          ? credential.getClientExtensionResults()
          : {}
    };
  }

  /* WebAuthn ceremonies -------------------------------------------------- */

  function passkeyLogin(beginUrl, completeUrl, email, tenantSlug) {
    return postJson(beginUrl, { email: email, tenant_slug: tenantSlug })
      .then(function (begin) {
        return navigator.credentials.get({
          publicKey: decodeRequestOptions(begin.publicKey)
        }).then(function (credential) {
          if (!credential) {
            throw makeError("cancelled");
          }
          return postJson(completeUrl, {
            challenge_id: begin.challenge_id,
            credential: serializeAssertion(credential),
            tenant_slug: tenantSlug
          });
        });
      })
      .catch(function (error) {
        throw credentialError(error);
      });
  }

  function passkeyRegister(beginUrl, completeUrl, name, inviteToken) {
    var beginBody = { name: name };
    if (inviteToken) {
      beginBody.invite_token = inviteToken;
    }
    return postJson(beginUrl, beginBody)
      .then(function (begin) {
        return navigator.credentials.create({
          publicKey: decodeCreationOptions(begin.publicKey)
        }).then(function (credential) {
          if (!credential) {
            throw makeError("cancelled");
          }
          var completeBody = {
            challenge_id: begin.challenge_id,
            credential: serializeAttestation(credential),
            name: name
          };
          if (inviteToken) {
            completeBody.invite_token = inviteToken;
          }
          return postJson(completeUrl, completeBody);
        });
      })
      .catch(function (error) {
        throw credentialError(error);
      });
  }

  function passkeyStepUp(beginUrl, completeUrl) {
    return postJson(beginUrl, {})
      .then(function (begin) {
        return navigator.credentials.get({
          publicKey: decodeRequestOptions(begin.publicKey)
        }).then(function (credential) {
          if (!credential) {
            throw makeError("cancelled");
          }
          return postJson(completeUrl, {
            challenge_id: begin.challenge_id,
            credential: serializeAssertion(credential)
          });
        });
      })
      .catch(function (error) {
        throw credentialError(error);
      });
  }

  /* Login page ------------------------------------------------------------ */

  function initLogin() {
    var form = document.querySelector('[data-lc-form="login"]');
    if (!form) {
      return;
    }

    var emailInput = byId("login-email");
    var tenantInput = byId("login-tenant");
    var totpInput = byId("login-totp-code");
    var recoveryInput = byId("login-recovery-code");
    var passkeyButton = form.querySelector('[data-lc-action="passkey-login"]');

    function readDetails() {
      return {
        email: emailInput ? emailInput.value.trim() : "",
        tenantSlug: tenantInput ? tenantInput.value.trim() : ""
      };
    }

    function handleSuccess(data) {
      window.location.assign((data && data.redirect) || homeUrl());
    }

    if (passkeyButton) {
      passkeyButton.addEventListener("click", function () {
        clearError();
        var details = readDetails();
        if (!details.email) {
          showError("email_required");
          if (emailInput) {
            emailInput.focus();
          }
          return;
        }
        setBusy(passkeyButton, true);
        passkeyLogin(
          passkeyButton.getAttribute("data-lc-begin-url"),
          passkeyButton.getAttribute("data-lc-complete-url"),
          details.email,
          details.tenantSlug
        ).then(handleSuccess, function (error) {
          setBusy(passkeyButton, false);
          showError(codeOf(error));
        });
      });
    }

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      clearError();
      var submitter = event.submitter || null;
      var factor = submitter ? submitter.getAttribute("data-lc-factor") : null;
      var totpCode = totpInput ? totpInput.value.replace(/\s+/g, "") : "";
      var recoveryCode = recoveryInput ? recoveryInput.value.trim() : "";
      if (!factor) {
        factor = recoveryCode && !totpCode ? "recovery" : "totp";
      }
      if (factor === "totp" && !totpCode && recoveryCode) {
        factor = "recovery";
      }
      var details = readDetails();
      if (!details.email) {
        showError("email_required");
        if (emailInput) {
          emailInput.focus();
        }
        return;
      }
      var body = { email: details.email, tenant_slug: details.tenantSlug };
      var button = submitter;
      if (factor === "totp") {
        if (!/^\d{6}$/.test(totpCode)) {
          showError("totp_format");
          if (totpInput) {
            totpInput.focus();
          }
          return;
        }
        body.code = totpCode;
        if (!button || button.getAttribute("data-lc-factor") !== "totp") {
          button = form.querySelector('[data-lc-factor="totp"]');
        }
      } else {
        if (!recoveryCode) {
          showError("recovery_required");
          if (recoveryInput) {
            recoveryInput.focus();
          }
          return;
        }
        body.code = recoveryCode;
        if (!button || button.getAttribute("data-lc-factor") !== "recovery") {
          button = form.querySelector('[data-lc-factor="recovery"]');
        }
      }
      var endpoint = button ? button.getAttribute("data-lc-endpoint") : null;
      if (!endpoint) {
        showError("generic");
        return;
      }
      setBusy(button, true);
      postJson(endpoint, body).then(handleSuccess, function (error) {
        setBusy(button, false);
        showError(codeOf(error));
      });
    });
  }

  /* Invite page (passkey registration) ------------------------------------ */

  function initInvite() {
    var button = document.querySelector('[data-lc-action="passkey-register"]');
    if (!button) {
      return;
    }
    button.addEventListener("click", function () {
      clearError();
      setBusy(button, true);
      passkeyRegister(
        button.getAttribute("data-lc-begin-url"),
        button.getAttribute("data-lc-complete-url"),
        "Primary passkey",
        button.getAttribute("data-lc-invite-token") || ""
      ).then(function (data) {
        if (data && data.next === "totp") {
          window.location.assign(
            button.getAttribute("data-lc-totp-url") || homeUrl()
          );
        } else {
          window.location.assign((data && data.redirect) || homeUrl());
        }
      }, function (error) {
        setBusy(button, false);
        showError(codeOf(error));
      });
    });
  }

  /* Step-up page ---------------------------------------------------------- */

  function initStepUp() {
    var form = document.querySelector('[data-lc-form="step-up"]');
    if (!form) {
      return;
    }
    var passkeyButton = form.querySelector('[data-lc-action="passkey-step-up"]');
    var totpInput = byId("step-up-totp-code");
    var recoveryInput = byId("step-up-recovery-code");

    function finish(data) {
      var next =
        (data && data.redirect) ||
        form.getAttribute("data-lc-next-url") ||
        homeUrl();
      window.location.assign(next);
    }

    if (passkeyButton) {
      passkeyButton.addEventListener("click", function () {
        clearError();
        setBusy(passkeyButton, true);
        passkeyStepUp(
          passkeyButton.getAttribute("data-lc-begin-url"),
          passkeyButton.getAttribute("data-lc-complete-url")
        ).then(finish, function (error) {
          setBusy(passkeyButton, false);
          showError(codeOf(error));
        });
      });
    }

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      clearError();
      var submitter = event.submitter || null;
      var factor = submitter ? submitter.getAttribute("data-lc-factor") : null;
      var totpCode = totpInput ? totpInput.value.replace(/\s+/g, "") : "";
      var recoveryCode = recoveryInput ? recoveryInput.value.trim() : "";
      if (!factor) {
        factor = recoveryCode && !totpCode ? "recovery" : "totp";
      }
      if (factor === "totp" && !totpCode && recoveryCode) {
        factor = "recovery";
      }
      var body = { method: factor };
      var button = submitter;
      if (factor === "totp") {
        if (!/^\d{6}$/.test(totpCode)) {
          showError("totp_format");
          if (totpInput) {
            totpInput.focus();
          }
          return;
        }
        body.code = totpCode;
        if (!button || button.getAttribute("data-lc-factor") !== "totp") {
          button = form.querySelector('[data-lc-factor="totp"]');
        }
      } else {
        if (!recoveryCode) {
          showError("recovery_required");
          if (recoveryInput) {
            recoveryInput.focus();
          }
          return;
        }
        body.code = recoveryCode;
        if (!button || button.getAttribute("data-lc-factor") !== "recovery") {
          button = form.querySelector('[data-lc-factor="recovery"]');
        }
      }
      var endpoint = button ? button.getAttribute("data-lc-endpoint") : null;
      if (!endpoint) {
        showError("generic");
        return;
      }
      setBusy(button, true);
      postJson(endpoint, body).then(finish, function (error) {
        setBusy(button, false);
        showError(codeOf(error));
      });
    });
  }

  /* TOTP setup page -------------------------------------------------------- */

  function initTotpSetup() {
    var form = document.querySelector('[data-lc-form="totp-confirm"]');
    if (!form) {
      return;
    }
    var codeInput = byId("totp-setup-code");

    /* Starting and rotating the key are plain CSRF-protected form posts; the
       server renders the page again with the new QR code and manual key. */

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      clearError();
      var code = codeInput ? codeInput.value.replace(/\s+/g, "") : "";
      if (!/^\d{6}$/.test(code)) {
        showError("totp_format");
        if (codeInput) {
          codeInput.focus();
        }
        return;
      }
      var button = form.querySelector('[data-lc-component="button"]');
      setBusy(button, true);
      postJson(form.getAttribute("action"), { code: code }).then(
        function (data) {
          var codes = data && Array.isArray(data.recovery_codes) ? data.recovery_codes : [];
          var recoveryUrl = form.getAttribute("data-lc-recovery-url");
          if (codes.length && recoveryUrl) {
            var stored = false;
            try {
              window.sessionStorage.setItem(RECOVERY_STORAGE_KEY, JSON.stringify(codes));
              stored = true;
            } catch (storageError) {
              stored = false;
            }
            if (stored) {
              window.location.assign(recoveryUrl);
            } else {
              showCodesInline(codes, form);
              setBusy(button, false);
            }
            return;
          }
          window.location.assign(homeUrl());
        },
        function (error) {
          setBusy(button, false);
          showError(codeOf(error));
        }
      );
    });
  }

  /* Recovery codes (shown once; handed over from the confirm response). --- */

  function showCodesInline(codes, form) {
    var list = document.createElement("ol");
    list.setAttribute("data-lc-component", "recovery-codes");
    codes.forEach(function (code) {
      var item = document.createElement("li");
      item.textContent = String(code);
      list.appendChild(item);
    });
    var note = document.createElement("p");
    note.setAttribute("data-lc-component", "alert");
    note.setAttribute("data-lc-variant", "warning");
    note.textContent =
      "Save these recovery codes now. They are shown once and cannot be shown again.";
    form.parentNode.insertBefore(note, form);
    form.parentNode.insertBefore(list, form);
    form.hidden = true;
  }

  function initRecoveryCodes() {
    var list = document.querySelector("[data-lc-recovery-codes]");
    if (!list) {
      return;
    }
    var empty = document.querySelector("[data-lc-recovery-empty]");

    function clearList() {
      while (list.firstChild) {
        list.removeChild(list.firstChild);
      }
    }

    if (list.children.length > 0) {
      if (empty) {
        empty.hidden = true;
      }
      return;
    }

    var codes = null;
    try {
      var raw = window.sessionStorage.getItem(RECOVERY_STORAGE_KEY);
      if (raw) {
        codes = JSON.parse(raw);
        window.sessionStorage.removeItem(RECOVERY_STORAGE_KEY);
      }
    } catch (storageError) {
      codes = null;
    }

    var valid =
      Array.isArray(codes) &&
      codes.length > 0 &&
      codes.every(function (code) {
        return typeof code === "string";
      });

    if (valid) {
      codes.forEach(function (code) {
        var item = document.createElement("li");
        item.textContent = code;
        list.appendChild(item);
      });
      if (empty) {
        empty.hidden = true;
      }
    } else {
      if (empty) {
        empty.hidden = false;
      }
    }

    window.addEventListener("pageshow", function (event) {
      if (event.persisted) {
        clearList();
        if (empty) {
          empty.hidden = false;
        }
      }
    });
  }

  /* Boot ------------------------------------------------------------------- */

  function passkeysSupported() {
    return !!(
      window.PublicKeyCredential &&
      navigator.credentials &&
      typeof navigator.credentials.create === "function" &&
      typeof navigator.credentials.get === "function"
    );
  }

  function init() {
    if (!passkeysSupported()) {
      all("[data-lc-passkey-note]").forEach(function (note) {
        note.hidden = false;
      });
      all('[data-lc-action^="passkey-"]').forEach(function (button) {
        button.disabled = true;
      });
    }
    /* Code-based sign-in and setup still work without WebAuthn support. */
    initLogin();
    initInvite();
    initStepUp();
    initTotpSetup();
    initRecoveryCodes();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
