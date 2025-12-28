(function () {
  function qs(sel, root) {
    return (root || document).querySelector(sel);
  }

  const modal = qs('[data-help-modal]');
  const body = qs('[data-help-body]');

  function openModal(section) {
    if (!modal || !body) return;
    modal.classList.add('is-open');
    modal.setAttribute('aria-hidden', 'false');
    body.innerHTML = '<div class="muted">Carregando...</div>';

    fetch('/help/fragment/' + encodeURIComponent(section))
      .then(function (r) {
        return r.text();
      })
      .then(function (html) {
        body.innerHTML = html;
      })
      .catch(function () {
        body.innerHTML = '<div class="flash__item">Não foi possível carregar a ajuda.</div>';
      });
  }

  function closeModal() {
    if (!modal) return;
    modal.classList.remove('is-open');
    modal.setAttribute('aria-hidden', 'true');
  }

  document.addEventListener('click', function (e) {
    const openBtn = e.target.closest('[data-help-open]');
    if (openBtn) {
      const section = openBtn.getAttribute('data-help-section') || 'help';
      openModal(section);
      return;
    }

    if (e.target.closest('[data-help-close]')) {
      closeModal();
    }
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') closeModal();
  });
})();
