import flask
import logging


def sql(request, cursor):
    value = request.GET['value']
    query = value
    cursor.execute(query)
    cursor.execute('constant', (value,))


def path(request):
    name = request.args.get('file')
    open(name)
    open('fixed')


def template(request):
    body = request.form['body']
    flask.render_template_string(body)
    flask.render_template_string('fixed', value=body)


def response(request):
    value = request.GET['value']
    return flask.make_response(value)


def location(request):
    target = request.args['target']
    return flask.redirect(target)


def audit(user):
    logging.info('user', user.name)
    logging.warning('credential', user.token)
    logging.debug(f'credential={user.token}')
    logging.debug(f'user={user.name}')


def fixed(request):
    value = 'constant'
    return flask.redirect(value)
