// PasskeyVault content script - injects autofill trigger on login forms

const VAULT_ICON = "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'><rect width='24' height='24' fill='%23007020'/><text x='12' y='17' font-size='14' text-anchor='middle' fill='white'>🔐</text></svg>";

let iconAdded = false;

function injectAutofillButton(input) {
  if (input.dataset.pvInjected) return;
  input.dataset.pvInjected = "true";

  const btn = document.createElement("button");
  btn.innerHTML = VAULT_ICON;
  btn.title = "PasskeyVault Autofill";
  btn.style.cssText = "position:absolute;right:4px;top:50%;transform:translateY(-50%);padding:4px;background:none;border:none;cursor:pointer;font-size:16px;z-index:9999;opacity:0.6;";
  btn.style.opacity = "0.6";
  btn.onmouseover = () => btn.style.opacity = "1";
  btn.onmouseout = () => btn.style.opacity = "0.6";
  btn.onclick = async (e) => {
    e.preventDefault();
    e.stopPropagation();
    const url = window.location.origin;
    chrome.runtime.sendMessage({ type: "GET_CREDS_FOR_URL", url }, (resp) => {
      if (resp.error === "not_logged_in") {
        alert("PasskeyVault: Please open the extension and log in first.");
        return;
      }
      if (resp.credentials && resp.credentials.length > 0) {
        const c = resp.credentials[0];
        if (input.type === "password") {
          const prev = input.form?.querySelector('input[type="text"], input[type="email"], [name*="user"], [name*="email"], [name*="login"]');
          if (prev) prev.value = c.username || "";
        }
        input.value = c.password || "";
        input.dispatchEvent(new Event("input", { bubbles: true }));
        input.dispatchEvent(new Event("change", { bubbles: true }));
      }
    });
  };

  const wrapper = document.createElement("div");
  wrapper.style.cssText = "position:relative;display:inline-block;width:100%;";
  input.parentNode.insertBefore(wrapper, input);
  wrapper.appendChild(input);
  wrapper.appendChild(btn);
}

function scanForms() {
  document.querySelectorAll("input[type='password']").forEach(injectAutofillButton);
  document.querySelectorAll("input:not([type])").forEach((input) => {
    if (/user|name|login|email|account/i.test(input.name || input.id)) {
      injectAutofillButton(input);
    }
  });
}

const observer = new MutationObserver(scanForms);
observer.observe(document.documentElement, { childList: true, subtree: true });
scanForms();
