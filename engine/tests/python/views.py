from django.http import HttpResponse, HttpResponseRedirect
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.safestring import mark_safe
import html


class View:
    def respond(self, request):
        data = Form(request.POST)
        if data.valid():
            target = data.cleaned_data['target']
            record = lookup()
            record.destination = target
            if enabled:
                return redirect(record.url())
            return HttpResponse(render_body(target))
        return redirect(request.get_full_path())

    def retry(self, request):
        try:
            work()
        except ValueError:
            query = request.GET.copy()
            target = f'{request.path}?{query.urlencode()}'
            if enabled:
                return HttpResponseRedirect(target)
        return redirect(reverse('home', args=[request.path]))

    def show(self, request):
        value = request.GET.get('name')
        if enabled:
            return HttpResponse(html.escape(value))
        value = 'safe'
        return HttpResponse(value)

    def find(self, request):
        return lookup(request.user)

    def detail(self, request):
        item = self.find(request)
        item.title = 'fixed'
        return redirect(item.url())


def preview(request):
    value = request.path
    audit()
    return HttpResponse(f'path: {value}')


RawSQL('SELECT value FROM items WHERE id = %s', (identifier,))
mark_safe(label('item') + ':')
logger.info(f'{format_name(user)}')
logger.info(f'{account.token}')
