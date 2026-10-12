"""Holdout: a Django blog application (views, forms, raw SQL, file handling)."""
import csv
import io
import os
import re
import uuid

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.db import connection
from django.http import FileResponse, Http404, HttpResponse, HttpResponseRedirect, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.html import escape
from django.utils.safestring import mark_safe
from django.views.decorators.csrf import csrf_exempt

from .models import Comment, Post

SLUG_RE = re.compile(r"^[a-z0-9-]+$")


def post_list(request):
    qs = Post.objects.filter(published=True)
    tag = request.GET.get("tag")
    if tag:
        qs = qs.filter(tags__name=tag)
    return render(request, "blog/list.html", {"posts": qs})


def search(request):
    term = request.GET.get("q", "")
    with connection.cursor() as cur:
        cur.execute("SELECT id, title FROM blog_post WHERE title LIKE '%" + term + "%'")  # VULN: SS001
        rows = cur.fetchall()
    return JsonResponse({"results": rows})


def search_safe(request):
    term = request.GET.get("q", "")
    with connection.cursor() as cur:
        cur.execute("SELECT id, title FROM blog_post WHERE title LIKE %s", ["%" + term + "%"])
        rows = cur.fetchall()
    return JsonResponse({"results": rows})


def archive(request, year):
    posts = Post.objects.raw("SELECT * FROM blog_post WHERE strftime('%%Y', created) = '" + year + "'")  # VULN: SS001
    return render(request, "blog/archive.html", {"posts": list(posts)})


def post_detail(request, slug):
    if not SLUG_RE.match(slug):
        raise Http404
    post = get_object_or_404(Post, slug=slug)
    return render(request, "blog/detail.html", {"post": post})


def comment_preview(request):
    text = request.POST.get("text", "")
    return HttpResponse("<div class='preview'>" + text + "</div>")  # VULN: SS006


def comment_preview_safe(request):
    text = request.POST.get("text", "")
    return HttpResponse("<div class='preview'>" + escape(text) + "</div>")


def render_widget(request):
    caption = request.GET.get("caption", "")
    return HttpResponse(mark_safe("<figure><figcaption>%s</figcaption></figure>" % caption))  # VULN: SS006


@login_required
def download_attachment(request, name):
    path = os.path.join(settings.MEDIA_ROOT, "attachments", name)
    return FileResponse(open(path, "rb"))  # VULN: SS004


@login_required
def download_by_id(request, attachment_id):
    path = os.path.join(settings.MEDIA_ROOT, "attachments", str(int(attachment_id)) + ".bin")
    return FileResponse(open(path, "rb"))


@csrf_exempt  # VULN: SS035
def webhook(request):
    return JsonResponse({"ok": True})


def go(request):
    target = request.GET.get("next", "/")
    return HttpResponseRedirect(target)  # VULN: SS009


def go_safe(request):
    target = request.GET.get("next", "/")
    if not target.startswith("/") or target.startswith("//"):
        target = "/"
    return redirect(target)


@login_required
def export_comments(request):
    out = io.StringIO()
    writer = csv.writer(out)
    for c in Comment.objects.filter(author=request.user):
        writer.writerow([c.id, c.body])
    return HttpResponse(out.getvalue(), content_type="text/csv")


def save_upload(request):
    f = request.FILES["file"]
    target = os.path.join(settings.MEDIA_ROOT, f.name)
    with open(target, "wb") as dst:  # VULN: SS004
        for chunk in f.chunks():
            dst.write(chunk)
    return JsonResponse({"saved": f.name})


def save_upload_safe(request):
    f = request.FILES["file"]
    target = os.path.join(settings.MEDIA_ROOT, uuid.uuid4().hex + ".bin")
    with open(target, "wb") as dst:
        for chunk in f.chunks():
            dst.write(chunk)
    return JsonResponse({"saved": os.path.basename(target)})
