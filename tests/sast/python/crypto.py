import hashlib
import json
import logging
import pickle
import random
import secrets
import tempfile

import jwt
import numpy
import paramiko
import torch
import yaml
from Crypto.Cipher import AES, DES
from lxml import etree

log = logging.getLogger(__name__)


def digests(data, password, user):
    # ruleid: python-weak-hash
    etag = hashlib.md5(data).hexdigest()
    # ok: python-weak-hash
    checksum = hashlib.md5(data, usedforsecurity=False).hexdigest()
    # ruleid: python-weak-hash
    legacy = hashlib.new("sha1", data)
    # ruleid: python-weak-hash
    named = hashlib.new(name="md5", data=data)
    # ok: python-weak-hash
    strong = hashlib.sha256(data).hexdigest()
    # ruleid: python-password-fast-hash
    stored = hashlib.sha256(password.encode()).hexdigest()
    # ruleid: python-password-fast-hash, python-weak-hash
    old = hashlib.md5(user.password.encode()).hexdigest()
    # ok: python-password-fast-hash
    derived = hashlib.pbkdf2_hmac("sha256", password.encode(), user.salt, 600_000)
    return etag, checksum, legacy, named, strong, stored, old, derived


def ciphers(key, iv):
    # ruleid: python-weak-cipher
    des = DES.new(key, DES.MODE_CBC, iv)
    # ruleid: python-weak-cipher
    ecb = AES.new(key, AES.MODE_ECB)
    # ok: python-weak-cipher
    gcm = AES.new(key, AES.MODE_GCM)
    return des, ecb, gcm


def tokens():
    # ruleid: python-insecure-random
    reset_token = "".join(random.choice("abcdef0123456789") for _ in range(32))
    # ok: python-insecure-random
    api_token = secrets.token_hex(32)
    # ok: python-insecure-random
    jitter = random.uniform(0, 1)
    return reset_token, api_token, jitter


def loads(blob, stream, path):
    # ruleid: python-pickle-deserialization
    obj = pickle.loads(blob)
    # ok: python-pickle-deserialization
    data = json.loads(blob)
    # ok: python-pickle-deserialization
    payload = pickle.dumps(obj)
    # ruleid: python-unsafe-yaml-load
    conf = yaml.load(stream)
    # ruleid: python-unsafe-yaml-load
    full = yaml.load(stream, Loader=yaml.Loader)
    # ok: python-unsafe-yaml-load
    safe = yaml.load(stream, Loader=yaml.SafeLoader)
    # ok: python-unsafe-yaml-load
    safer = yaml.safe_load(stream)
    # ruleid: python-torch-unsafe-load
    model = torch.load(path)
    # ok: python-torch-unsafe-load
    weights = torch.load(path, weights_only=True)
    # ruleid: python-torch-unsafe-load
    arr = numpy.load(path, allow_pickle=True)
    # ok: python-torch-unsafe-load
    plain = numpy.load(path)
    return obj, data, payload, conf, full, safe, safer, model, weights, arr, plain


def xml(doc):
    # ruleid: python-xml-external-entities
    parser = etree.XMLParser(resolve_entities=True)
    # ok: python-xml-external-entities
    hardened = etree.XMLParser(resolve_entities=False, no_network=True)
    return etree.fromstring(doc, parser), etree.fromstring(doc, hardened)


def tokens_jwt(token, key):
    # ruleid: python-jwt-unverified
    claims = jwt.decode(token, options={"verify_signature": False})
    # ok: python-jwt-unverified
    verified = jwt.decode(token, key, algorithms=["HS256"])
    # ruleid: python-jwt-hardcoded-secret
    issued = jwt.encode({"sub": "1"}, "not-so-secret", algorithm="HS256")
    # ok: python-jwt-hardcoded-secret
    signed = jwt.encode({"sub": "1"}, key, algorithm="HS256")
    return claims, verified, issued, signed


def ssh(host):
    client = paramiko.SSHClient()
    # ruleid: python-ssh-auto-add-host-key
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    # ruleid: python-ssh-auto-add-host-key
    client.set_missing_host_key_policy(policy=paramiko.WarningPolicy)
    # ok: python-ssh-auto-add-host-key
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(host)


def temp():
    # ruleid: python-insecure-temp-file
    name = tempfile.mktemp()
    # ok: python-insecure-temp-file
    handle, other = tempfile.mkstemp()
    return name, handle, other


def audit(user, password, token):
    # ruleid: python-sensitive-logging
    log.info("login %s %s", user.name, password)
    # ruleid: python-sensitive-logging
    logging.debug(f"token={token}")
    # ok: python-sensitive-logging
    log.info("password reset for %s", user.name)
