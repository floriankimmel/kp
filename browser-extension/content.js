// Finds one-time-code fields and fills the current code from kp.
//
// On its own it only ever asks kp without unlocking: a page load never
// triggers Touch ID. Unlocking needs a click on the "locked" hint or the
// keyboard shortcut. Nothing is submitted; the code is only typed in.

(() => {
  const TEXT_TYPES = new Set(["text", "tel", "number", "password", ""]);
  const WORDS = new Set(["otp", "totp", "2fa", "mfa", "tfa", "onetime", "twofactor", "passcode"]);
  const PAIRS = [
    ["one", "time"], ["two", "factor"], ["verification", "code"], ["security", "code"],
    ["auth", "code"], ["authentication", "code"], ["authenticator", "code"], ["login", "code"],
  ];

  // "otpCode" → otp, code. Whole words only: "footprint" must not read as "otp".
  const words = (text) =>
    text.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);

  function describes(input) {
    const label = input.labels?.[0]?.textContent ?? "";
    const text = [input.name, input.id, input.placeholder, input.getAttribute("aria-label"), label].join(" ");
    const found = words(text);
    return found.some((w) => WORDS.has(w)) || PAIRS.some(([a, b]) => found.includes(a) && found.includes(b));
  }

  const usable = (input) =>
    TEXT_TYPES.has(input.type) && !input.disabled && !input.readOnly && input.getClientRects().length > 0 &&
    getComputedStyle(input).visibility !== "hidden";

  const wantsCode = (input) => (input.autocomplete ?? "").includes("one-time-code") || describes(input);

  // Six to eight one-character boxes in a row: a code split into digits.
  function segments(root) {
    const boxes = [...root.querySelectorAll("input")].filter((i) => i.maxLength === 1 && usable(i));
    for (const box of boxes) {
      let parent = box.parentElement;
      for (let depth = 0; parent && depth < 3; depth++, parent = parent.parentElement) {
        const group = boxes.filter((b) => parent.contains(b));
        if (group.length >= 6 && group.length <= 8) return group;
        if (group.length > 8) break;
      }
    }
    return null;
  }

  /** The field(s) a code belongs in: one input, or one input per digit. */
  function findTarget(root = document) {
    const group = segments(root);
    if (group) return group;
    const single = [...root.querySelectorAll("input")].find((i) => usable(i) && i.maxLength !== 1 && wantsCode(i));
    return single ? [single] : null;
  }

  function type(input, text) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(input, text);
    input.dispatchEvent(new InputEvent("input", { bubbles: true, data: text, inputType: "insertText" }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fill(target, code) {
    if (target.length === 1) {
      target[0].focus({ preventScroll: true });
      type(target[0], code);
      return;
    }
    [...code].slice(0, target.length).forEach((digit, i) => {
      target[i].focus({ preventScroll: true });
      type(target[i], digit);
    });
  }

  const isEmpty = (target) => target.every((input) => input.value === "");

  const ask = (prompt) =>
    new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage({ type: "codes", prompt }, (response) =>
          resolve(response ?? { ok: false, error: chrome.runtime.lastError?.message }));
      } catch (error) {
        resolve({ ok: false, error: String(error) }); // extension reloaded under this page
      }
    });

  // A code about to expire would be rejected by the time it is submitted.
  async function codes(prompt) {
    let response = await ask(prompt);
    const soon = response.matches?.length ? Math.min(...response.matches.map((m) => m.remaining)) : 99;
    if (response.ok && soon <= 2) {
      await new Promise((done) => setTimeout(done, soon * 1000 + 300));
      response = await ask(false);
    }
    return response;
  }

  // --- hint next to the field: "locked" or a choice between accounts ---

  let hint = null;

  function closeHint() {
    hint?.remove();
    hint = null;
  }

  function showHint(anchor, rows, autoClose) {
    closeHint();
    hint = document.createElement("div");
    const shadow = hint.attachShadow({ mode: "closed" });
    const box = anchor.getBoundingClientRect();
    const style = document.createElement("style");
    style.textContent = `
      .panel { position: fixed; z-index: 2147483647; font: 13px/1.4 system-ui, sans-serif;
        background: #1f2328; color: #f0f3f6; border-radius: 8px; padding: 4px; min-width: 180px;
        box-shadow: 0 6px 24px rgba(0, 0, 0, .35); }
      button { display: block; width: 100%; text-align: left; border: 0; border-radius: 5px;
        background: none; color: inherit; font: inherit; padding: 6px 10px; cursor: pointer; }
      button:hover, button:focus { background: #3d444d; outline: none; }
      button[disabled] { cursor: default; opacity: .8; }
      small { display: block; opacity: .7; }`;
    const panel = document.createElement("div");
    panel.className = "panel";
    panel.style.left = `${Math.max(4, box.left)}px`;
    panel.style.top = `${box.bottom + 6}px`;
    for (const row of rows) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = row.title;
      if (row.detail) button.appendChild(Object.assign(document.createElement("small"), { textContent: row.detail }));
      if (row.run) {
        button.addEventListener("click", () => {
          closeHint();
          row.run();
        });
      } else {
        button.disabled = true;
      }
      panel.appendChild(button);
    }
    shadow.append(style, panel);
    document.documentElement.appendChild(hint);
    if (autoClose) setTimeout(closeHint, autoClose);
  }

  document.addEventListener("keydown", (event) => event.key === "Escape" && closeHint(), true);
  document.addEventListener("mousedown", (event) => hint && !hint.contains(event.target) && closeHint(), true);

  // --- deciding what to do with kp's answer ---

  async function offer(target, prompt) {
    const response = await codes(prompt);
    const anchor = target[0];
    if (!anchor.isConnected) return;
    if (response.locked) {
      const detail = response.error ?? "Click to unlock with Touch ID";
      showHint(anchor, [{ title: "kp is locked", detail, run: () => offer(target, true) }]);
      return;
    }
    if (!response.ok) {
      if (prompt) showHint(anchor, [{ title: "kp: no code", detail: response.error }], 4000);
      return;
    }
    const matches = response.matches ?? [];
    if (matches.length === 0) {
      if (prompt) showHint(anchor, [{ title: "No one-time code for this site" }], 2500);
      return;
    }
    if (matches.length === 1) {
      if (prompt || isEmpty(target)) fill(target, matches[0].code);
      return;
    }
    showHint(anchor, matches.map((m) => ({ title: m.title, detail: m.username, run: () => fill(target, m.code) })));
  }

  // --- automatic: when a code field shows up ---

  const seen = new WeakSet();

  function scan() {
    const target = findTarget();
    if (!target || seen.has(target[0]) || !isEmpty(target)) return;
    seen.add(target[0]);
    offer(target, false);
  }

  let pending = null;
  new MutationObserver(() => {
    clearTimeout(pending);
    pending = setTimeout(scan, 300);
  }).observe(document.documentElement, { childList: true, subtree: true });
  scan();

  // --- keyboard shortcut: the focused field, whatever it is called ---

  function focusedInput() {
    let active = document.activeElement;
    while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
    return active instanceof HTMLInputElement && usable(active) ? active : null;
  }

  chrome.runtime.onMessage.addListener((message) => {
    if (message?.type !== "fill") return;
    const focused = focusedInput();
    const found = findTarget();
    const target = focused && !(found?.includes(focused)) && focused.maxLength !== 1 ? [focused] : found;
    if (target && (document.hasFocus() || found)) offer(target, true);
  });
})();
