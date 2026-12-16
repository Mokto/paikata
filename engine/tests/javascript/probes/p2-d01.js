el.innerHTML = location.hash;
document.write(window.location.search);
window.addEventListener("message", function (e) {
  el.innerHTML = e.data;
});
window.addEventListener('message', (e) => {
  el.innerHTML = e.data;
});
window.addEventListener('message', (e) => (el.innerHTML = e.data));
window.addEventListener('message', e => { el.innerHTML = e.data.x; });
$('#x').html(location.hash);
el.insertAdjacentHTML('beforeend', document.referrer);
el.innerHTML = DOMPurify.sanitize(location.hash);
el.innerHTML = foo.location.hash;
window.addEventListener('message', (e, x) => { el.innerHTML = e.data; });
const h = location.hash;
el.innerHTML = h;
jQuery(x).append(location.hash);
el.outerHTML += location.hash;
el.innerHTML = 'a' + document.URL;
setTimeout(window.name);
new Function(location.href);
el.innerHTML = `${location.search}`;
window.addEventListener('message', function (e) { setTimeout(() => { el.innerHTML = e.data; }); });
window.addEventListener('message', handler);
function handler(e) { el.innerHTML = e.data; }
$(x).html(location.hash, 1);
document.body.innerHTML = location.hash;
