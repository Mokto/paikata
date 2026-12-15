const params = new URLSearchParams(location.search);
const title = document.getElementById('title');
// ruleid: dom-xss
title.innerHTML = params.get('title');
// ruleid: dom-xss
document.write('<a href="' + document.referrer + '">back</a>');
// ruleid: dom-xss
$('#out').html(decodeURIComponent(location.hash.slice(1)));
// ok: dom-xss
title.textContent = params.get('title');
// ok: dom-xss
title.innerHTML = DOMPurify.sanitize(params.get('title'));
// ok: dom-xss
title.innerHTML = '<b>static</b>';

window.addEventListener('message', (event) => {
  // ruleid: dom-xss
  document.getElementById('msg').innerHTML = event.data.html;
});

// ruleid: postmessage-any-origin
window.parent.postMessage({ token: sessionStorage.token }, '*');
// ok: postmessage-any-origin
window.parent.postMessage({ ready: true }, 'https://app.example.invalid');
