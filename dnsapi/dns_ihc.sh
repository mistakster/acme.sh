#!/usr/bin/env sh
# shellcheck disable=SC2034
dns_ihc_info='IHC.RU Internet Hosting Center
Site: my.ihc.ru
Docs: github.com/acmesh-official/acme.sh/wiki/dnsapi2#dns_ihc
Options:
 IHC_Username Username
 IHC_Password Password
 IHC_DnsZoneId DNS zone id. The numeric id from the zone management URL (my.ihc.ru/dnsZone/index/NNNNNNN).
Author: Vladimir Kuznetsov
'

IHC_Api="https://my.ihc.ru"
# my.ihc.ru sits behind DDoS-Guard, which can reject requests with a non-browser
# User-Agent, so we override acme.sh's default UA with a browser-like one.
IHC_UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:152.0) Gecko/20100101 Firefox/152.0"

########  Public functions #####################

# Usage: dns_ihc_add  _acme-challenge.www.domain.com  "XKrxpRBosdIKFzxW_CT3KLZNf6q0HG9i01zxXp5CPBs"
# Add a TXT record.
dns_ihc_add() {
  fulldomain=$1
  txtvalue=$2

  _info "Using IHC.RU to add TXT record."
  _debug fulldomain "$fulldomain"
  _debug txtvalue "$txtvalue"

  if ! _ihc_init; then
    return 1
  fi

  if ! _ihc_login; then
    _err "IHC.RU login failed for user $IHC_Username."
    return 1
  fi

  # Fetch the zone records. This also gives us the zone's apex domain name,
  # which we need to derive the record name relative to the zone.
  if ! _ihc_get_records; then
    return 1
  fi

  if ! _ihc_get_sub_domain "$fulldomain"; then
    return 1
  fi
  _debug _sub_domain "$_sub_domain"

  _debug "Adding TXT record $_sub_domain in zone $IHC_DnsZoneId."
  content="$(printf '%s' "$txtvalue" | _url_encode)"
  postdata="name=$_sub_domain&type=TXT&content=$content&id=$IHC_DnsZoneId"

  _ihc_post "$postdata" "$IHC_Api/dnsZone/createRecord"
  if _contains "$_response" '"type":"error"'; then
    _err "IHC.RU failed to add the TXT record."
    _err "$_response"
    return 1
  fi

  # Verify by re-reading the zone records.
  if ! _ihc_get_records; then
    return 1
  fi
  if [ -z "$(_ihc_find_record "$_sub_domain" "$txtvalue")" ]; then
    _err "IHC.RU did not store the TXT record for $fulldomain."
    return 1
  fi

  _info "Added the TXT record for $fulldomain at IHC.RU."
  return 0
}

# Usage: dns_ihc_rm  _acme-challenge.www.domain.com  "XKrxpRBosdIKFzxW_CT3KLZNf6q0HG9i01zxXp5CPBs"
# Remove the TXT record after validation.
dns_ihc_rm() {
  fulldomain=$1
  txtvalue=$2

  _info "Using IHC.RU to remove TXT record."
  _debug fulldomain "$fulldomain"
  _debug txtvalue "$txtvalue"

  if ! _ihc_init; then
    return 1
  fi

  if ! _ihc_login; then
    _err "IHC.RU login failed for user $IHC_Username."
    return 1
  fi

  if ! _ihc_get_records; then
    return 1
  fi

  if ! _ihc_get_sub_domain "$fulldomain"; then
    return 1
  fi
  _debug _sub_domain "$_sub_domain"

  _record_id="$(_ihc_find_record "$_sub_domain" "$txtvalue")"
  _debug _record_id "$_record_id"
  if [ -z "$_record_id" ]; then
    _info "No matching TXT record found at IHC.RU, nothing to delete."
    return 0
  fi

  _debug "Deleting record $_record_id from zone $IHC_DnsZoneId."
  _ihc_post "id=$IHC_DnsZoneId&recordId=$_record_id" "$IHC_Api/dnsZone/deleteRecord"
  if _contains "$_response" '"type":"error"'; then
    _err "IHC.RU failed to delete the TXT record."
    _err "$_response"
    return 1
  fi

  _info "Deleted the TXT record for $fulldomain at IHC.RU."
  return 0
}

####################  Private functions below ##################################

# Read and validate credentials and the configured zone id.
_ihc_init() {
  IHC_Username="${IHC_Username:-$(_readaccountconf_mutable IHC_Username)}"
  IHC_Password="${IHC_Password:-$(_readaccountconf_mutable IHC_Password)}"
  if [ -z "$IHC_Username" ] || [ -z "$IHC_Password" ]; then
    IHC_Username=""
    IHC_Password=""
    _err "You haven't specified your IHC.RU username and password yet."
    _err "Please export them as IHC_Username / IHC_Password and try again."
    return 1
  fi
  _saveaccountconf_mutable IHC_Username "$IHC_Username"
  _saveaccountconf_mutable IHC_Password "$IHC_Password"

  IHC_DnsZoneId="${IHC_DnsZoneId:-$(_readdomainconf IHC_DnsZoneId)}"
  if [ -z "$IHC_DnsZoneId" ]; then
    _err "You haven't specified the IHC.RU DNS zone id yet."
    _err "Open the zone in my.ihc.ru and copy the number from the URL"
    _err "(my.ihc.ru/dnsZone/index/NNNNNNN), then export it as IHC_DnsZoneId."
    return 1
  fi
  _savedomainconf IHC_DnsZoneId "$IHC_DnsZoneId"
  _debug IHC_DnsZoneId "$IHC_DnsZoneId"
  return 0
}

# Log in via Spring Security and capture the session cookies.
_ihc_login() {
  _debug "Logging in to IHC.RU as $IHC_Username."
  username="$(printf '%s' "$IHC_Username" | _url_encode)"
  password="$(printf '%s' "$IHC_Password" | _url_encode)"

  export _H1="User-Agent: $IHC_UA"
  export _H2="X-Requested-With: XMLHttpRequest"
  export _H3="Referer: $IHC_Api/login/auth"
  export _H4=""
  export _H5=""

  _response="$(_post "j_username=$username&j_password=$password" "$IHC_Api/j_spring_security_check?ajax=true" "" "POST" "application/x-www-form-urlencoded; charset=UTF-8")"
  _debug2 _response "$_response"

  if ! _contains "$_response" '"url":"/"'; then
    _debug "Login response did not indicate success."
    return 1
  fi

  # Collect every cookie the server set (JSESSIONID plus the DDoS-Guard cookies)
  # and replay them on subsequent requests.
  IHC_Cookie="$(grep -i '^set-cookie:' "$HTTP_HEADER" | sed 's/^[Ss]et-[Cc]ookie:[[:space:]]*//' | cut -d';' -f1 | tr '\n' ';' | sed 's/;/; /g')"
  _secure_debug IHC_Cookie "$IHC_Cookie"
  if ! _contains "$IHC_Cookie" "JSESSIONID="; then
    _err "IHC.RU login did not return a JSESSIONID cookie."
    return 1
  fi
  return 0
}

# Fetch all records for the configured zone.
# Sets _ihc_records (raw JSON) and _ihc_domain (zone apex domain).
_ihc_get_records() {
  _ihc_post "id=$IHC_DnsZoneId" "$IHC_Api/dnsZone/records"

  if ! _contains "$_response" '"records":'; then
    _err "IHC.RU failed to list records for zone $IHC_DnsZoneId."
    _err "Check that IHC_DnsZoneId is correct and the session is valid."
    return 1
  fi

  _ihc_records="$_response"
  _ihc_domain="$(printf '%s' "$_ihc_records" | sed -e 's/.*"domain":{"name":"//' -e 's/".*//')"
  _debug _ihc_domain "$_ihc_domain"
  if [ -z "$_ihc_domain" ]; then
    _err "Could not determine the zone domain name from IHC.RU."
    return 1
  fi
  return 0
}

# Derive the record name relative to the zone apex.
# Sets _sub_domain. Requires _ihc_domain (from _ihc_get_records).
_ihc_get_sub_domain() {
  _fulldomain="$1"
  _domain_escaped="$(printf '%s' "$_ihc_domain" | sed 's/\./\\./g')"
  _sub_domain="$(printf '%s' "$_fulldomain" | sed "s/\\.${_domain_escaped}\$//")"
  if [ "$_sub_domain" = "$_fulldomain" ]; then
    _err "Domain '$_fulldomain' is not inside zone '$_ihc_domain' (id $IHC_DnsZoneId)."
    _err "Check that IHC_DnsZoneId points to the right zone."
    return 1
  fi
  return 0
}

# Find the record id for a given name + TXT value in the cached records JSON.
# Echoes the record id, or nothing if not found.
_ihc_find_record() {
  _name="$1"
  _value="$2"
  printf '%s' "$_ihc_records" | sed 's/},{/}\n{/g' \
    | grep '"type":"TXT"' \
    | grep "\"name\":\"$_name\"" \
    | grep -F "$_value" \
    | _egrep_o '"id":[0-9]+' \
    | _head_n 1 \
    | sed 's/"id"://'
}

# POST to an authenticated endpoint with the session cookies and browser headers.
_ihc_post() {
  _data="$1"
  _url="$2"
  export _H1="Cookie: $IHC_Cookie"
  export _H2="User-Agent: $IHC_UA"
  export _H3="X-Requested-With: XMLHttpRequest"
  export _H4="Referer: $IHC_Api/dnsZone/index/$IHC_DnsZoneId"
  export _H5=""
  _response="$(_post "$_data" "$_url" "" "POST" "application/x-www-form-urlencoded; charset=UTF-8")"
  _response="$(printf '%s' "$_response" | _normalizeJson)"
  _debug2 _response "$_response"
}
