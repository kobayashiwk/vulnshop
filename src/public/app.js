"use strict";

let token = "";
const output = document.querySelector("#result");

document.querySelector("#login").addEventListener("submit", async (event) => {
  event.preventDefault();
  const response = await fetch("/api/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      email: document.querySelector("#email").value,
      password: document.querySelector("#password").value
    })
  });
  const result = await response.json();
  token = result.token || "";
  document.querySelector("#loginResult").textContent = token ? "Signed in" : JSON.stringify(result, null, 2);
});

document.querySelector("#send").addEventListener("click", async () => {
  try {
    const method = document.querySelector("#method").value.toUpperCase();
    const options = { method, headers: { authorization: `Bearer ${token}` } };
    if (!['GET', 'HEAD'].includes(method)) {
      options.headers["content-type"] = "application/json";
      options.body = document.querySelector("#body").value;
    }
    const response = await fetch(document.querySelector("#url").value, options);
    output.textContent = `${response.status}\n${await response.text()}`;
  } catch (error) {
    output.textContent = error.message;
  }
});
