// GraphQL explorer
(function () {
  "use strict";
  var form = document.getElementById("gql-form");
  var out = document.getElementById("gql-result");
  if (!form) { return; }
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var vars = {};
    try { vars = JSON.parse(form.variables.value || "{}"); } catch (e) { out.textContent = "Variables must be JSON."; return; }
    out.textContent = "Running…";
    window.NexaLink.api("POST", form.getAttribute("data-endpoint"), { query: form.query.value, variables: vars })
      .then(function (res) { out.textContent = JSON.stringify(res.data, null, 2); })
      .catch(function () { out.textContent = "The request failed."; });
  });
})();
