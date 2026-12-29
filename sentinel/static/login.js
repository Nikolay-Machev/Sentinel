"use strict";
const form = document.getElementById("login");
const token = document.getElementById("token");
const status = document.getElementById("status");
const button = form.querySelector("button");
form.addEventListener("submit", async event => {
  event.preventDefault();
  if (button.disabled) return;
  button.disabled = true;
  status.textContent = "";
  const body = JSON.stringify({token: token.value});
  token.value = "";
  try {
    const response = await fetch("/auth/login", {
      method: "POST", credentials: "same-origin", cache: "no-store",
      headers: {"Content-Type": "application/json"}, body,
    });
    if (response.ok) { location.replace("/"); return; }
    status.textContent = response.status === 429
      ? "Too many attempts. Try again in a minute."
      : "Sign-in failed. Check the token and deployment origin.";
  } catch {
    status.textContent = "Unable to reach Sentinel. Try again.";
  } finally {
    button.disabled = false;
    token.focus();
  }
});
