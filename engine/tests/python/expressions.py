from django import forms as ui
from django.db import models
from django.utils.safestring import mark_safe
from pathlib import Path
import hashlib
import requests


class Record(models.Model):
    name = models.CharField(
        max_length=50,  # display limit
    )


def show(request, user, *models):
    logger.warning('%s' % user.password)
    logger.info('user {}: {}'.format(user.name, user.token))
    logger.info('a {} {}'.format(user.name, user.id))
    logger.info('result: ' f'{user.name}')
    logger.info(f'{user.token}' ' suffix')
    logger.info(user.accounts[0].name)
    label = Path(request.path).name
    store.open(request.path)
    hashlib.sha256(label.encode('utf-8'))
    requests .get('https://example.invalid/', verify=False)
    result = build(label, ui, models)
    return mark_safe(result)


RawSQL('SELECT name ' 'FROM items', ())
