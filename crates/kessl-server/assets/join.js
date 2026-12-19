// The join page: the share link is in the URL's fragment, which browsers never send to the
// server. Point the button at it, and open it once (the browser asks to open kessl).
(function () {
  var link = decodeURIComponent(location.hash.slice(1));
  var open = document.getElementById("open");
  var missing = document.getElementById("missing");
  if (link.indexOf("kessl://") !== 0) {
    open.style.display = "none"; // the button style overrides the hidden attribute
    missing.hidden = false;
    return;
  }
  open.href = link;
  open.addEventListener("click", function () { document.getElementById("after").hidden = false; });
  location.href = link;
  document.getElementById("after").hidden = false;
})();
