import hashlib
import ipaddress
import re
from ansible.errors import  AnsibleFilterError
from ansible.module_utils.six import string_types
from ansible.module_utils.common.collections import is_sequence
from urllib.parse import urlsplit

def is_wildcard(domain):
  if '*' in domain:
    parts = domain.split('.',1)
    if len(parts) > 1:
      rest = parts[1]
      if '*' not in rest:
        return True
  return False

def wildcard_domains(domains):
  wildcards = set()
  for domain in domains:
    url = urlsplit(domain)
    host = url.hostname if url.hostname else domain
    if is_wildcard(host):
      wildcards.add( host.split('.',1)[1] )
  return list(wildcards)

def wildcarded(domain,wildcards):
  if len(domain.split('.',1)) > 1:
    ends = domain.split('.',1)[1]
    for matcher in wildcards:
      if ends == matcher:
        return matcher
  return domain

def host2rx(host, de=False):
  host = host.replace(".","\\\\.") if de else host.replace(".","\\.")
  host = host.replace("*","[a-z0-9][a-z0-9-]{0,61}[a-z0-9]?")
  return host

def add_rule(rule, url, entry_count):
  host = urlsplit(url).hostname
  if '*' in host:
    if not is_wildcard(host):
      raise AnsibleFilterError("Malformed url %s (%s) ..." % (url, entry_count))
    host = host2rx(host)
    host = f"(?i)^{host}$"
    rule = f"{rule} || HostRegexp(`{host}`)" if rule else f"HostRegexp(`{host}`)"
  else:
    rule = f"{rule} || Host(`{host}`)" if rule else f"Host(`{host}`)"
  return rule

def noduplicates(lst):
  seen = set()
  result = []
  for item in lst:
    if item not in seen:
      seen.add(item)
      result.append(item)
  return result

def normalize_redirect(value):
  if value is None:
    return None
  if isinstance(value, string_types):
    parts = value.split(":", 1)
    to = parts[0]
    priority = None
    if len(parts) > 1 and parts[1] != "":
      try:
        priority = int(parts[1])
      except ValueError:
        raise AnsibleFilterError("redirect priority '%s' is not an integer ..." % parts[1])
  elif isinstance(value, dict):
    if "to" not in value:
      raise AnsibleFilterError("redirect missing 'to' key ...")
    to = value["to"]
    priority = value.get("priority")
  else:
    raise AnsibleFilterError("redirect must be string or dict, got %s instead ..." % type(value))
  return { "to": to, "priority": priority }

def normalize_entrypoints(ingress):
  defaults = {
    "http":  { "type": "http",  "address": "", "port": 80,  "default": False, "http3": True, "redirect": { "to": "https", "priority": 1 } },
    "https": { "type": "https", "address": "", "port": 443, "default": True,  "http3": True, "redirect": None },
  }
  entrypoints = ingress.get("entrypoint")
  if not entrypoints:
    ingress["entrypoint"] = defaults
    return
  if not isinstance(entrypoints, dict):
    raise AnsibleFilterError("entrypoint must be a dict, got %s instead ..." % type(entrypoints))
  normalized = {}
  for name, spec in entrypoints.items():
    if spec == "default":
      if name not in defaults:
        raise AnsibleFilterError("entrypoint '%s' has no built-in 'default', only http/https do ..." % name)
      normalized[name] = dict(defaults[name])
      continue
    spec = spec or {}
    if not isinstance(spec, dict):
      raise AnsibleFilterError("entrypoint '%s' must be a dict or 'default', got %s instead ..." % (name, type(spec)))
    etype = spec.get("type")
    if etype not in ( "http", "https" ):
      raise AnsibleFilterError("entrypoint '%s' has invalid type '%s', must be 'http' or 'https' ..." % (name, etype))
    normalized[name] = {
      "type": etype,
      "address": spec.get("address", spec.get("bind", "")),
      "port": spec.get("port", 80 if etype == "http" else 443),
      "default": spec.get("default", False),
      "http3": spec.get("http3", True),
      "redirect": normalize_redirect(spec.get("redirect")),
    }
  for name, ep in normalized.items():
    if ep["redirect"] and ep["redirect"]["to"] not in normalized:
      raise AnsibleFilterError("entrypoint '%s' redirect target '%s' is not a defined entrypoint ..." % (name, ep["redirect"]["to"]))
  ingress["entrypoint"] = normalized

def resolve_cert_path(path, store):
  if path.startswith("/"):
    return path
  if not store:
    raise AnsibleFilterError("relative certificate '%s' requires tls.store to be set ..." % path)
  return "%s/%s.pem" % (store.rstrip("/"), path)

def normalize_certificates(ingress):
  tls = ingress.get("tls")
  if not tls:
    return
  certs = tls.get("certificates")
  if not certs:
    return
  provider = ingress.get("provider") or {}
  if "file" not in provider:
    raise AnsibleFilterError("tls.certificates requires the file provider (provider.file) to be enabled ...")
  store = tls.get("store")
  resolved = []
  for entry in certs:
    if isinstance(entry, string_types):
      cert = key = entry
    elif isinstance(entry, dict):
      cert = entry.get("cert")
      if not cert:
        raise AnsibleFilterError("certificate entry missing 'cert' key ...")
      key = entry.get("key", cert)
    else:
      raise AnsibleFilterError("certificate entry must be string or dict, got %s instead ..." % type(entry))
    resolved.append({ "certFile": resolve_cert_path(cert, store), "keyFile": resolve_cert_path(key, store) })
  tls["certificates"] = resolved

def expand_redirects(ingress):
  redirects = ingress.pop("redirect", None)
  if not redirects:
    return
  if not isinstance(redirects, list):
    raise AnsibleFilterError("redirect must be a list, got %s instead ..." % type(redirects))
  vhosts = ingress.setdefault("vhost", [])
  for entry in redirects:
    if not isinstance(entry, dict):
      raise AnsibleFilterError("redirect entry must be a dict, got %s instead ..." % type(entry))
    to = entry.get("to")
    if not to:
      raise AnsibleFilterError("redirect entry missing 'to' key ...")
    if "://" not in to:
      to = "https://" + to
    frm = entry.get("from")
    if not frm:
      raise AnsibleFilterError("redirect entry missing 'from' key ...")
    sources = [ frm ] if isinstance(frm, string_types) else list(frm)
    urls = []
    for src in sources:
      scheme = urlsplit(src).scheme
      if scheme in ( "", "http2s" ):
        host = urlsplit(src).hostname or src
        urls.append("http://" + host)
        urls.append("https://" + host)
      else:
        urls.append(src)
    vhosts.append({ "to": to, "config": { "url": urls } })

ALLOW_NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

def is_address(entry):
  try:
    ipaddress.ip_network(entry, strict=False)
  except ValueError:
    return False
  return True

def allow_entries(value, where):
  entries = [ value ] if isinstance(value, string_types) else value
  if not is_sequence(entries) or not entries:
    raise AnsibleFilterError("%s: allow must be a name or a non-empty list ..." % where)
  for entry in entries:
    if not isinstance(entry, string_types) or not entry:
      raise AnsibleFilterError("%s: allow entry '%s' must be a non-empty string ..." % (where, entry))
  return entries

def allow_sets(sets):
  if not sets:
    return {}
  if not isinstance(sets, dict):
    raise AnsibleFilterError("setup.ingress.allow must be a mapping of set name to addresses, got %s instead ..." % type(sets))
  result = {}
  for name in sorted(sets):
    if not isinstance(name, string_types) or not ALLOW_NAME.match(name):
      raise AnsibleFilterError("allow set name '%s' must be lowercase letters, digits and dashes ..." % name)
    where = "allow set '%s'" % name
    for entry in allow_entries(sets[name], where):
      if not is_address(entry):
        raise AnsibleFilterError("%s: '%s' is not an IP address or CIDR ..." % (where, entry))
    result[name] = noduplicates(allow_entries(sets[name], where))
  return result

def resolve_allow(value, sets, ident, where):
  entries = allow_entries(value, where)
  ranges = []
  for entry in entries:
    if is_address(entry):
      ranges.append(entry)
    elif entry in sets:
      ranges.extend(sets[entry])
    else:
      raise AnsibleFilterError("%s: allow '%s' is neither an IP address/CIDR nor a set in setup.ingress.allow ..." % (where, entry))
  if len(entries) == 1 and entries[0] in sets:
    return { "middleware": "allow-%s" % entries[0] }
  return { "middleware": "allow-%s" % ident, "ranges": noduplicates(ranges) }

TCP_NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
TCP_HOST = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:.]+\])$")

def tcp_names(sni, entry_count):
  names = [ sni ] if isinstance(sni, string_types) else sni
  if not is_sequence(names) or not names:
    raise AnsibleFilterError("tcp sni must be a name or a non-empty list of names (tcp %s) ..." % entry_count)
  result = []
  for name in names:
    if not isinstance(name, string_types) or not TCP_NAME.match(name.lower()):
      raise AnsibleFilterError("tcp sni '%s' is not a plain host name, no scheme, path, port or wildcard (tcp %s) ..." % (name, entry_count))
    result.append(name.lower())
  return noduplicates(result)

def tcp_address(address, entry_count):
  if not isinstance(address, string_types) or ":" not in address:
    raise AnsibleFilterError("tcp upstream '%s' must be host:port (tcp %s) ..." % (address, entry_count))
  host, port = address.rsplit(":", 1)
  if not TCP_HOST.match(host.lower()):
    raise AnsibleFilterError("tcp upstream '%s' has an invalid host, IPv6 goes in brackets (tcp %s) ..." % (address, entry_count))
  if not port.isdigit() or not 0 < int(port) < 65536:
    raise AnsibleFilterError("tcp upstream '%s' has an invalid port (tcp %s) ..." % (address, entry_count))
  return address

def tcp_alpn(alpn, entry_count):
  protocols = [ alpn ] if isinstance(alpn, string_types) else alpn
  if not is_sequence(protocols) or not protocols:
    raise AnsibleFilterError("tcp alpn must be a protocol or a non-empty list of protocols (tcp %s) ..." % entry_count)
  for protocol in protocols:
    if not isinstance(protocol, string_types) or not protocol or len(protocol.encode("utf-8")) > 255 or any(c.isspace() for c in protocol):
      raise AnsibleFilterError("tcp alpn '%s' must be a non-empty protocol id without spaces, e.g. h2 or http/1.1 (tcp %s) ..." % (protocol, entry_count))
  return noduplicates(protocols)

def tcp_servers(upstream, entry_count):
  entries = [ upstream ] if isinstance(upstream, string_types) else upstream
  if not is_sequence(entries) or not entries:
    raise AnsibleFilterError("tcp upstream must be host:port or a non-empty list (tcp %s) ..." % entry_count)
  servers = []
  for entry in entries:
    if isinstance(entry, string_types):
      servers.append({ "address": tcp_address(entry, entry_count) })
    elif isinstance(entry, dict):
      server = { "address": tcp_address(entry.get("address"), entry_count) }
      if "weight" in entry:
        weight = entry["weight"]
        if isinstance(weight, bool) or not isinstance(weight, int) or weight < 0:
          raise AnsibleFilterError("tcp upstream weight '%s' must be a non-negative integer (tcp %s) ..." % (weight, entry_count))
        server["weight"] = weight
      servers.append(server)
    else:
      raise AnsibleFilterError("tcp upstream server must be host:port or a dict, got %s instead (tcp %s) ..." % (type(entry), entry_count))
  return servers

def process_tcp(ingress, providers, runtime_files, tls_domains, sets):
  entries = ingress.get("tcp")
  if entries is None:
    return
  if not is_sequence(entries):
    raise AnsibleFilterError("tcp must be a list, got %s instead ..." % type(entries))
  entrypoint = "https"
  if ingress["entrypoint"].get(entrypoint, {}).get("type") != "https":
    raise AnsibleFilterError("tcp routes need the https-type entrypoint '%s' ..." % entrypoint)
  https_hosts = set(tls_domains)
  seen_sni = set()
  config = []
  entry_count = 0
  for entry in entries:
    entry_count = entry_count + 1
    if not isinstance(entry, dict):
      raise AnsibleFilterError("tcp entry must be a dict, got %s instead (tcp %s) ..." % (type(entry), entry_count))
    if "sni" not in entry or "upstream" not in entry:
      raise AnsibleFilterError("tcp entry needs 'sni' and 'upstream' (tcp %s) ..." % entry_count)
    names = tcp_names(entry["sni"], entry_count)
    for name in names:
      if name in seen_sni:
        raise AnsibleFilterError("tcp sni '%s' already defined (tcp %s) ..." % (name, entry_count))
      if name in https_hosts:
        raise AnsibleFilterError("tcp sni '%s' is already served over https by a vhost or the dashboard (tcp %s) ..." % (name, entry_count))
      seen_sni.add(name)
    passthrough = entry.get("passthrough", False)
    if not isinstance(passthrough, bool):
      raise AnsibleFilterError("tcp passthrough must be true or false (tcp %s) ..." % entry_count)
    tls = entry.get("tls")
    alpn = None
    if "alpn" in entry:
      if passthrough:
        raise AnsibleFilterError("tcp 'alpn' needs terminated TLS, it does not work with 'passthrough' (tcp %s) ..." % entry_count)
      alpn = tcp_alpn(entry["alpn"], entry_count)
    if passthrough:
      if tls is not None:
        raise AnsibleFilterError("tcp 'tls' and 'passthrough' are mutually exclusive (tcp %s) ..." % entry_count)
      tls = None
    else:
      if tls is None:
        tls = "http" if "http" in providers else "none"
      elif tls not in providers:
        raise AnsibleFilterError("TLS provider '%s' used in tcp %s is not defined (tcp %s) ..." % (tls, names[0], entry_count))
      tls_domains.update(names)
    tcp_file = "tcp-%s.yaml" % names[0]
    runtime_files.append(tcp_file)
    tcp_id = hashlib.md5(tcp_file.encode("utf-8")).hexdigest()[:12]
    allow = None
    if "allow" in entry:
      allow = resolve_allow(entry["allow"], sets, tcp_id, "tcp %s (tcp %s)" % (names[0], entry_count))
    config.append({
      "id": tcp_id,
      "file": tcp_file,
      "sni": names,
      "rule": " || ".join("HostSNI(`%s`)" % name for name in names),
      "entrypoints": [ entrypoint ],
      "passthrough": passthrough,
      "tls": tls,
      "alpn": alpn,
      "servers": tcp_servers(entry["upstream"], entry_count),
      "allow": allow,
    })
  ingress["tcp"] = config

def process_ingress_config(ingress, allow=None):
  sets = allow_sets(allow)
  ingress["allow"] = sets
  normalize_entrypoints(ingress)
  normalize_certificates(ingress)
  expand_redirects(ingress)
  runtime_files = [ "config.yaml" ]
  tls_domains = set()

  acme_files = {
    "acme.dns.%s.json" % entry.get("provider") for entry in ingress.get("acme", {}).get("dns", [])
  }

  providers = {
    entry.get("name") or entry.get("provider") for entry in ingress.get("acme", {}).get("dns", [])
  }
  providers.add("none")

  acme_http = ingress.get("acme",{}).get("http",False)
  if acme_http:
    providers.add("http")
    acme_files.add("acme.http.json")

  ingress.setdefault("acme", {})
  ingress["acme"]["files"] = list(acme_files)

  dashboard = ingress.get("dashboard", {})
  dashboard_url = dashboard.get("url")
  if dashboard_url:
    dashboard_ep = dashboard.get("entrypoint", dashboard.get("via"))
    if dashboard_ep is not None:
      if dashboard_ep not in ingress["entrypoint"]:
        raise AnsibleFilterError("dashboard entrypoint '%s' is not defined ..." % dashboard_ep)
      dashboard["entrypoint"] = dashboard_ep
      dashboard_tls = ingress["entrypoint"][dashboard_ep]["type"] == "https"
    else:
      dashboard_tls = urlsplit(dashboard_url).scheme in [ 'https', 'http2s' ]
    if dashboard_tls:
      tls_domains.add(urlsplit(dashboard_url).hostname)

  if 'vhost' not in ingress:
    process_tcp(ingress, providers, runtime_files, tls_domains, sets)
    ingress["files"] = runtime_files
    ingress["tls_domains"] = list(tls_domains)
    return ingress

  vhosts = ingress.get("vhost", [])

  config  = []
  seen_san = set()
  seen_url = set()
  seen_redirect = set()
  chains = {}
  wildcard_provider = {}
  entry_count = 0
  for vhost in vhosts:
    entry_count = entry_count + 1
    redirect_target = set()
    if not 'config' in vhost:
      raise AnsibleFilterError("'config' key not present (%s) ..." % entry_count)

    cfg = vhost["config"]

    runtime = {}

    has_upstream = 'upstream' in cfg
    has_backend  = 'backend' in cfg

    if has_upstream and has_backend:
      raise AnsibleFilterError("Both 'upstream' and 'backend' are defined; only one must be used (%s) ..." % entry_count)

    if has_upstream or has_backend:
      backend = cfg['upstream'] if has_upstream else cfg['backend']
      if isinstance(backend, str):
        if not urlsplit(backend).scheme in [ "http", "https" ]:
          raise AnsibleFilterError("Neither http:// nor https:// scheme is set for the backend: %s (%s) ..." % (backend, entry_count))
        backend = { 'servers': [ { 'url': backend } ] }
      elif isinstance(backend, dict):
        if 'servers' not in backend:
          raise AnsibleFilterError("missing servers key for backend (%s) ..." % (entry_count))
        if not isinstance(backend['servers'], list):
          raise AnsibleFilterError("backend servers should be a list, got %s instead (%s) ..." % (type(backend['servers']), entry_count))
        for srv in backend['servers']:
          if 'url' not in srv:
            raise AnsibleFilterError("missing url for backend servers (%s) ..." % (entry_count))
          if not urlsplit(srv['url']).scheme in [ "http", "https" ]:
            raise AnsibleFilterError("Neither http:// nor https:// scheme is set for the backend: %s (%s) ..." % (srv.url, entry_count))
      else:
        raise AnsibleFilterError("backend must be string or dictonary, got %s instead (%s) ..." % (type(backend), entry_count))
      runtime["backend"] = backend
      redirect = False
    elif 'url' in cfg:
      runtime["backend"] = "noop@internal"
      redirect = True
    else:
      raise AnsibleFilterError("Neither a backend nor a redirect is defined (%s) ..." % entry_count)

    san = cfg.get("san", [])
    sans = []
    if isinstance(san, string_types):
      sans.append(san)
    elif is_sequence(san):
      sans.extend(san)
    else:
      raise AnsibleFilterError("san must be string or list, got %s instead (%s) ..." % (type(san), entry_count))
    sans_empty = not sans

    # redirect only mode
    if redirect:
      if not 'to' in vhost:
        raise AnsibleFilterError("'to' key not present for redirect (%s) ..." % entry_count)
      to = vhost["to"]
      if not isinstance(to, string_types):
        raise AnsibleFilterError("'to' must be string, got %s instead (%s) ..." % (type(url), entry_count))
      if not urlsplit(to).scheme in [ "http", "https" ]:
        raise AnsibleFilterError("Neither http:// nor https:// scheme is set for redirect target: %s ..." % to)
      idx=0
      while True:
        idx += 1
        redirect_file =  "redir-%s-%s.yaml" % (urlsplit(to).hostname,idx)
        if redirect_file in runtime_files:
          continue
        runtime["file"] = redirect_file
        break
      runtime["id"] = hashlib.md5(redirect_file.encode("utf-8")).hexdigest()[:12]

      if 'url' not in cfg:
        raise AnsibleFilterError("'url' key not present for redirect entry %s (%s) ..." % (to,entry_count))

      url = cfg["url"]
      urls = []
      if isinstance(url, string_types):
        urls.append(url)
      elif is_sequence(url):
        urls.extend(url)
      else:
        raise AnsibleFilterError("url must be string or list, got %s instead (%s) ..." % (type(url), entry_count))
      for url in urls:
        if url in seen_url:
          raise AnsibleFilterError("url already defined %s (%s) ..." % (url, entry_count))
        seen_url.add(url)
      runtime["url"] = urls
    else:
      if 'url' not in vhost:
        raise AnsibleFilterError("'url' key not present (%s) ..." % entry_count)
      url = vhost["url"]
      urls = []
      if isinstance(url, string_types):
        urls.append(url)
      elif is_sequence(url):
        urls.extend(url)
      else:
        raise AnsibleFilterError("url must be string or list, got %s instead (%s) ..." % (type(url), entry_count))
      for url in urls:
        if url in seen_url:
          raise AnsibleFilterError("url already defined %s (%s) ..." % (url, entry_count))
        seen_url.add(url)
      runtime["url"] = urls
      url = urls[0]
      runtime["id"] = hashlib.md5(url.encode("utf-8")).hexdigest()[:12]
      runtime["file"] = "vhost-" + urlsplit(url).hostname + ".yaml"

    runtime_files.append(runtime["file"])

    if 'auth' in cfg:
      auth = cfg["auth"]
      if redirect:
        raise AnsibleFilterError("auth is not supported on a redirect-only vhost (%s) ..." % entry_count)
      if not isinstance(auth, dict) or list(auth.keys()) != ["basic"] or not isinstance(auth["basic"], string_types) or not auth["basic"]:
        raise AnsibleFilterError("auth must be a mapping with one key, basic: <user set> (%s) ..." % entry_count)
      runtime["auth"] = { "basic": auth["basic"] }

    if 'allow' in cfg:
      runtime["allow"] = resolve_allow(cfg["allow"], sets, runtime["id"], "%s (%s)" % (urls[0], entry_count))

    tls = cfg.get("tls")
    if tls:
      if tls not in providers:
        raise AnsibleFilterError("TLS provider '%s' used in %s is not defined (%s) ..." % (tls, urls[0], entry_count))
      runtime["tls"] = tls
    else:
      if "http" in providers:
        runtime["tls"] = "http"
      else:
        runtime["tls"] = "none"
    tls = runtime["tls"]

    rule_http = str()
    rule_https = str()
    http = https = http2s = False
    seen_http = set()
    seen_https = set()
    for url in urls:
      host = urlsplit(url).hostname
      scheme = urlsplit(url).scheme
      if not scheme in [ 'http','https','http2s' ]:
          raise AnsibleFilterError("Unsupported url %s (%s) ..." % (url, entry_count))
      if 'redirect' not in cfg:
        cfg['redirect'] = []
      if scheme == "http2s":
        http = https = True
        cfg['redirect'].append("http2s://" + host)
        tls_domains.add(host)
        if sans_empty:
          sans.append(host)
        if host not in seen_http:
          seen_http.add(host)
          rule_http = add_rule(rule_http, url, entry_count)
        if host not in seen_https:
          seen_https.add(host)
          rule_https = add_rule(rule_https, url, entry_count)
      if scheme == "https":
        https = True
        if redirect:
          cfg['redirect'].append("https://" + host)
        tls_domains.add(host)
        if sans_empty:
          sans.append(host)
        if host not in seen_https:
          seen_https.add(host)
          rule_https = add_rule(rule_https, url, entry_count)
      if scheme == "http":
        http = True
        if redirect:
          cfg['redirect'].append("http://" + host)
        if host not in seen_http:
          seen_http.add(host)
          rule_http = add_rule(rule_http, url, entry_count)

    if http2s and (http or https):
      raise AnsibleFilterError("Mixed http2s and http or https schemes %s (%s) ..." % (urls[0], entry_count))

    create_chain = True
    if 'redirect' in cfg:
      redir = cfg["redirect"]
      if isinstance(redir, string_types):
        redir = [ redir ]
      elif not is_sequence(redir):
        raise AnsibleFilterError("redirect must be string or list, got %s instead (%s) ..." % (type(redir), entry_count))
      redirects_list = list(dict.fromkeys(redir))
      redirects = []
      if redirect:
        to = vhost['to']
      else:
        to = urls[0]
      to_host = urlsplit(to).hostname
      to_scheme = urlsplit(to).scheme
      if to_scheme == "http2s":
        to_scheme = "https"
      to = to_scheme + "://" + to_host + "${1}"
      to_file = "move-%s-%s.yaml" % (to_scheme, to_host)
      to_id = hashlib.md5(to_file.encode("utf-8")).hexdigest()[:12]
      for rdir in redirects_list:
        #if isinstance(rdir, string_types):
        #  raise AnsibleFilterError("redirect entry must be string, got %s instead (%s) ..." % (type(rdir), entry_count))
        host = urlsplit(rdir).hostname
        scheme = urlsplit(rdir).scheme
        if not scheme in [ 'http','https','http2s' ]:
          raise AnsibleFilterError("Unsupported url %s for redirect (%s) ..." % (rdir, entry_count))
        if scheme == "http2s":
          url = "http2s://" + host
          if url in seen_redirect:
            raise AnsibleFilterError("redirect url already defined (http2s) %s (%s) ..." % (url, entry_count))
          seen_redirect.add(url)
          redirects.append( { "kind": "http2s", "id": to_id })
          if host not in seen_http:
            seen_http.add(host)
            rule_http = add_rule(rule_http, url, entry_count)
          if host not in seen_https:
            seen_https.add(host)
            rule_https = add_rule(rule_https, url, entry_count)
          if sans_empty:
            sans.append(host)
          create_chain = False
          tls_domains.add(host)
        else:
          url = scheme + "://" + host
          if url in seen_redirect:
            raise AnsibleFilterError("redirect url already defined %s (%s) ..." % (url, entry_count))
          seen_redirect.add(url)
          if scheme == "http":
            http = True
            if host not in seen_http:
              seen_http.add(host)
              rule_http = add_rule(rule_http, url, entry_count)
          if scheme == "https":
            https = True
            tls_domains.add(host)
            if host not in seen_https:
              seen_https.add(host)
              rule_https = add_rule(rule_https, url, entry_count)
            if sans_empty:
              sans.append(host)
          redirects.append( { "kind": "redirect", "id": to_id })
      unique = []
      seen = set()
      for d in redirects:
        t = tuple(sorted(d.items()))
        if t not in seen:
          seen.add(t)
          unique.append(d)
      runtime["redirects"] = unique
      if to not in redirect_target and create_chain:
        chains[to] = { "rule": "(?i)^https?://[^/]+(.+)", "url": to, "host": to_host,  "scheme": to_scheme, "file": to_file, "id": to_id }
        runtime_files.append(to_file)
        redirect_target.add(to)

    runtime["rule"] = { "http": rule_http, "https": rule_https }
    runtime["scheme"] = {}
    runtime["scheme"]["http2s"] = http2s
    runtime["scheme"]["https"] = https
    runtime["scheme"]["http"] = http

    via = cfg.get("entrypoint", cfg.get("via"))
    if via is None:
      http_eps = [ "http" ]
      https_eps = [ "https" ]
    else:
      if isinstance(via, string_types):
        via = [ via ]
      elif not is_sequence(via):
        raise AnsibleFilterError("via must be string or list, got %s instead (%s) ..." % (type(via), entry_count))
      http_eps = []
      https_eps = []
      for ep_name in via:
        if ep_name not in ingress["entrypoint"]:
          raise AnsibleFilterError("vhost entrypoint '%s' is not defined (%s) ..." % (ep_name, entry_count))
        if ingress["entrypoint"][ep_name]["type"] == "http":
          http_eps.append(ep_name)
        else:
          https_eps.append(ep_name)
      if http and not http_eps:
        raise AnsibleFilterError("vhost %s serves http but 'via' lists no http-type entrypoint (%s) ..." % (urls[0], entry_count))
      if https and not https_eps:
        raise AnsibleFilterError("vhost %s serves https but 'via' lists no https-type entrypoint (%s) ..." % (urls[0], entry_count))
    runtime["entrypoints"] = { "http": http_eps, "https": https_eps }

    runtime["san"] = noduplicates(sans)
    runtime["redirect"] = redirect

    seen_san.update(sans)
    wildcards = wildcard_domains(sans)
    wildcard_provider.update({wildcard: tls for wildcard in wildcards})
    config.append(runtime)

  process_tcp(ingress, providers, runtime_files, tls_domains, sets)

  seen_san=list(seen_san)
  ingress["wildcard"] = {}
  ingress["wildcard"]["domain"] = wildcard_domains(seen_san)
  ingress["wildcard"]["provider"] =  wildcard_provider

  # Update vhosts with wildcard domain
  wildcards = ingress["wildcard"]["domain"]
  for entry in config:
    update = False
    for san in entry['san']:
      wildcard = wildcarded(san, wildcards)
      if wildcard != san:
        update = True
      else:
        update = False
        break
    if update:
      tls_domains.discard(san)
      entry['tls'] = wildcard_provider[wildcard]
      entry['san'] = [ wildcard, '*.' + wildcard ]

  ingress["tls_domains"] = list(tls_domains)
  ingress["config"] = config
  ingress["files"] = runtime_files
  ingress.setdefault("acme", {})
  ingress["acme"]["used"] = list(providers)
  ingress["redirect"] = chains
  return ingress

class FilterModule(object):
  def filters(self):
    return {
      'process_ingress_config': process_ingress_config
    }
