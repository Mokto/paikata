from django.http import HttpResponse
from django.template import Template
from django.urls import reverse


class View:
    def go(self, request):
        target = request.GET.get('next')
        if enabled():
            target += suffix
            if not valid(target):
                target = reverse('home')
        return flask.redirect(target)

    def data(self, request):
        message = ''
        if key := request.GET.get('key'):
            try:
                lookup(key)
            except ValueError:
                message = 'missing {}'.format(key)
        return {'message': message, 'other': None}

    def show(self, request):
        context = self.data(request)
        return HttpResponse(context['message'])

    @action(detail=True)
    def preview(self, request):
        return HttpResponse((request.GET.get('text') or ''))

    def render(self, request, rows):
        for (one, two), three in rows:
            log(one, two, three)
        page = Template(self.template)
        body = ''
        if request.user:
            body += page.render({})
        return django.utils.safestring.mark_safe(body)

    def local(self, request, objects):
        if enabled():
            objects = objects.filter(active=True)
        return flask.redirect(objects.first().get_absolute_url())

    def details(self, request, obj):
        return self.response(obj, request)

    def response(self, obj, request):
        return flask.redirect(obj.get_absolute_url())
