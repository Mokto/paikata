import os
import requests


def command(request):
    return os.system(request.GET['value'])


def expression(request):
    return eval(request.GET['value'])


def send(request):
    return requests.get(request.GET['value'], timeout=5)


def fixed(request):
    os.system('fixed')
    eval('fixed')
    requests.get('fixed', timeout=5)
