(function () {
  'use strict';

  function greetingFor(hour) {
    if (hour < 12) return 'Good morning';
    if (hour < 18) return 'Good afternoon';
    return 'Good evening';
  }

  function renderBanner() {
    const params = new URLSearchParams(window.location.search);
    const name = params.get('name') || 'there';
    const banner = document.getElementById('welcome-banner');
    banner.innerHTML = '<h2>' + greetingFor(new Date().getHours()) + ', ' + name + '!</h2>';
  }

  function renderTips(tips) {
    const list = document.getElementById('tips');
    tips.forEach(function (tip) {
      const li = document.createElement('li');
      li.textContent = tip.title;
      list.appendChild(li);
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    renderBanner();
    fetch('/api/tips')
      .then(function (r) { return r.json(); })
      .then(renderTips);
  });
})();
