// Holdout (browser JavaScript): DOM XSS and client-side redirects, jQuery and plain DOM.
(function () {
  var params = new URLSearchParams(window.location.search);

  function showWelcome() {
    var name = params.get('name');
    document.getElementById('welcome').innerHTML = 'Hello, ' + name; // VULN: SS006
  }

  function showWelcomeSafe() {
    var name = params.get('name');
    document.getElementById('welcome').textContent = 'Hello, ' + name;
  }

  function renderTag() {
    var tag = decodeURIComponent(window.location.hash.slice(1));
    $('#tags').html('<span class="tag">' + tag + '</span>'); // VULN: SS006
  }

  function renderTagSafe() {
    var tag = decodeURIComponent(window.location.hash.slice(1));
    $('#tags').text(tag);
  }

  function login() {
    var next = params.get('next');
    window.location = next; // VULN: SS009
  }

  function loginSafe() {
    var next = params.get('next');
    if (next && next.charAt(0) === '/' && next.charAt(1) !== '/') {
      window.location = next;
    }
  }

  function writeBanner() {
    document.write('<div class="banner">' + document.referrer + '</div>'); // VULN: SS006
  }

  function runTimer() {
    var delay = params.get('t');
    setTimeout('tick(' + delay + ')', 100); // VULN: SS003
  }

  function loadProfile(userId) {
    fetch('/api/users/' + encodeURIComponent(userId)).then(function (r) { return r.json(); }).then(function (u) {
      document.getElementById('bio').insertAdjacentHTML('beforeend', u.bio);
    });
  }

  showWelcome();
  showWelcomeSafe();
  renderTag();
  renderTagSafe();
  login();
  loginSafe();
  writeBanner();
  runTimer();
  loadProfile(params.get('uid'));
})();
