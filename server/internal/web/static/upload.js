// SPDX-License-Identifier: Apache-2.0

for (const form of document.querySelectorAll("form[data-upload]")) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button");
    const feedback = form.querySelector(".upload-error");
    const data = new FormData(form);
    const label = button.textContent;
    feedback.hidden = true;
    button.disabled = true;
    button.textContent = "Uploading…";
    try {
      const response = await fetch(form.action, {
        method: "POST",
        credentials: "same-origin",
        headers: {"X-CSRF-Token": form.dataset.csrf},
        body: data,
        redirect: "manual",
      });
      if (response.status !== 204) {
        const type = response.headers.get("Content-Type") || "";
        const message = type.startsWith("text/plain") && response.status < 500
          ? (await response.text()).trim()
          : "The upload could not be completed. Check your sign-in and try again.";
        throw new Error(message);
      }
      if (form.dataset.return) {
        window.location.assign(form.dataset.return);
      } else {
        const artwork = form.closest("details.artwork");
        if (artwork) sessionStorage.setItem("store-open-artwork", window.location.pathname);
        window.location.reload();
      }
    } catch (error) {
      feedback.textContent = error.message;
      feedback.hidden = false;
      button.disabled = false;
      button.textContent = label;
    }
  });
}

const artwork = document.querySelector("details.artwork");
if (artwork && sessionStorage.getItem("store-open-artwork") === window.location.pathname) {
  artwork.open = true;
  sessionStorage.removeItem("store-open-artwork");
}
