from django.db import connection
from django.db.models.expressions import RawSQL
from django.http import HttpResponse, HttpResponseRedirect
from django.shortcuts import render
from django.utils.html import format_html
from django.utils.safestring import mark_safe

from .models import Order, User


def search(request):
    term = request.GET["q"]
    # ruleid: python-sql-injection
    users = User.objects.raw("SELECT * FROM auth_user WHERE username = '%s'" % term)
    # ok: python-sql-injection
    safe = User.objects.raw("SELECT * FROM auth_user WHERE username = %s", [term])
    # ruleid: python-sql-injection
    orders = Order.objects.annotate(v=RawSQL("SELECT price FROM t WHERE id = " + request.GET["id"], []))
    # ruleid: python-sql-injection
    flagged = Order.objects.extra(where=["owner = '%s'" % term])
    with connection.cursor() as cursor:
        # ok: python-sql-injection
        cursor.execute("SELECT * FROM t WHERE owner = %s", [term])
    # ruleid: python-reflected-xss
    return HttpResponse("<p>Results for " + term + "</p>" + str([users, safe, orders, flagged]))


def go(request):
    # ruleid: python-open-redirect
    return HttpResponseRedirect(request.GET.get("next"))


def show(request, comment):
    # ruleid: python-unsafe-markup
    body = mark_safe(comment.text)
    # ok: python-unsafe-markup
    header = mark_safe("<hr>")
    # ok: python-unsafe-markup
    line = format_html("<b>{}</b>", comment.text)
    return render(request, "show.html", {"body": body, "header": header, "line": line})


def report(table):
    with connection.cursor() as cursor:
        # ruleid: python-sql-injection
        cursor.execute(f"SELECT count(*) FROM {table}")
        # ok: python-sql-injection
        cursor.execute("SELECT count(*) FROM reports")
