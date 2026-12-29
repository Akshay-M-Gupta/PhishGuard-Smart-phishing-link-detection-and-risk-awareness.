(function () {
  const input = document.getElementById("id_url");
  if (!input) return;
  document.querySelectorAll(".sample-chip").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const val = btn.getAttribute("data-url");
      if (val) {
        input.value = val;
        input.focus();
      }
    });
  });
})();
