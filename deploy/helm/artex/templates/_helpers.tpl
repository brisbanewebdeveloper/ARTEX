{{/* Release-scoped base name for every object. 40 characters leave room for
     the suffixes and for the admission policy names. */}}
{{- define "artex.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 40 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{/* Selector labels of one component: include "artex.selector" (list . "panel").
     They never change, so Deployment and StatefulSet selectors stay valid on upgrade. */}}
{{- define "artex.selector" -}}
{{- $root := index . 0 -}}
app.kubernetes.io/name: {{ $root.Chart.Name }}
app.kubernetes.io/instance: {{ $root.Release.Name }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end -}}

{{/* All labels of one component: include "artex.labels" (list . "panel"). */}}
{{- define "artex.labels" -}}
{{- $root := index . 0 -}}
{{ include "artex.selector" . }}
{{- with $root.Values.images.tag }}
app.kubernetes.io/version: {{ . | quote }}
{{- end }}
app.kubernetes.io/part-of: artex
app.kubernetes.io/managed-by: {{ $root.Release.Service }}
helm.sh/chart: {{ printf "%s-%s" $root.Chart.Name $root.Chart.Version | replace "+" "_" }}
{{- end -}}

{{/* Validate once from the always-rendered panel template. Keep image settings
     fixed even when rendering with schema validation disabled. */}}
{{- define "artex.validateReview" -}}
{{- if or (eq .Release.Namespace "default") (not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" .Release.Namespace)) -}}
{{- fail "static review requires a valid non-default namespace" -}}
{{- end -}}
{{- $images := .Values.images -}}
{{- if or (ne $images.pullPolicy "Never") (ne .Values.postgres.pullPolicy "Never") -}}
{{- fail "images.pullPolicy and postgres.pullPolicy must both be Never" -}}
{{- end -}}
{{- if $images.pullSecrets -}}
{{- fail "images.pullSecrets must be empty for static review" -}}
{{- end -}}
{{- range $key, $repo := dict "artex" "artex" "runner" "artex-runner" "worker" "artex-worker" "egressProxy" "artex-egress-proxy" -}}
{{- if ne (index $images $key).repository $repo -}}
{{- fail (printf "images.%s.repository must be %s for local review" $key $repo) -}}
{{- end -}}
{{- end -}}
{{- if ne .Values.postgres.image "postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d" -}}
{{- fail "postgres.image must retain the pinned PostgreSQL image" -}}
{{- end -}}
{{- end -}}

{{/* Use a synthetic tag or digest on a fixed local repository name. */}}
{{- define "artex.image" -}}
{{- $root := index . 0 -}}
{{- $img := index . 1 -}}
{{- if $img.digest -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $img.digest) -}}
{{- fail "invalid local image digest" -}}
{{- end -}}
{{- printf "%s@%s" $img.repository $img.digest -}}
{{- else -}}
{{- $tag := required "set images.tag or a per-image tag or digest for static review" ($img.tag | default $root.Values.images.tag) -}}
{{- if not (regexMatch "^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$" $tag) -}}
{{- fail "invalid local image tag" -}}
{{- end -}}
{{- printf "%s:%s" $img.repository $tag -}}
{{- end -}}
{{- end -}}

{{- define "artex.secretName" -}}
{{- required "existingSecret is required for static review. Supply a synthetic name only" .Values.existingSecret -}}
{{- end -}}

{{- define "artex.dataClaim" -}}
{{- .Values.persistence.data.existingClaim | default (printf "%s-data" (include "artex.fullname" .)) -}}
{{- end -}}

{{- define "artex.keysClaim" -}}
{{- .Values.persistence.keys.existingClaim | default (printf "%s-keys" (include "artex.fullname" .)) -}}
{{- end -}}

{{- define "artex.sandboxClaim" -}}
{{- .Values.persistence.sandbox.existingClaim | default (printf "%s-sandbox" (include "artex.fullname" .)) -}}
{{- end -}}

{{/* Non-empty when the sandbox volume is ReadWriteOnce: the panel, the runner
     and every task pod must then run on one node. */}}
{{- define "artex.pinToNode" -}}
{{- if eq .Values.persistence.sandbox.accessMode "ReadWriteOnce" -}}true{{- end -}}
{{- end -}}

{{/* ARTEX_KUBE_CLUSTER_CIDRS: sandbox.clusterCIDRs plus the API server addresses,
     which on managed clusters often lie outside the node range. Both are
     required (the schema also refuses them empty): without them the runner
     could reach any address on 443 and 6443, and the panel every private range.
     Both must be network addresses: the backend and the admission policies
     read 10.42.0.5/16 as 10.42.0.0/16, but the chart's NetworkPolicies carry
     it as written, which the API server refuses from Kubernetes 1.36
     (StrictIPCIDRValidation) and each CNI reads in its own way. */}}
{{- define "artex.clusterCIDRs" -}}
{{- $c := .Values.sandbox.clusterCIDRs -}}
{{- $a := .Values.networkPolicy.apiServerCIDRs -}}
{{- if not $c -}}
{{- fail "sandbox.clusterCIDRs is required: the cluster's pod, service and node CIDRs, which no task scope may open (see values.yaml for how to find them)" -}}
{{- end -}}
{{- if not $a -}}
{{- fail "networkPolicy.apiServerCIDRs is required: the kubernetes Service IP (kubectl get svc kubernetes -n default) and the API server endpoint addresses (kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes)" -}}
{{- end -}}
{{- range $name, $l := dict "sandbox.clusterCIDRs" $c "networkPolicy.apiServerCIDRs" $a -}}
{{- range $l -}}
{{- if include "artex.hostBits" . -}}
{{- fail (printf "%s: %s has bits set beyond its prefix length: list the network address (all host bits 0), or a single address as /32 or /128" $name .) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- join "," (uniq (concat $c $a)) -}}
{{- end -}}

{{/* Non-empty when an IPv4 or IPv6 CIDR has bits set beyond its prefix length.
     The address as hex digits (8 or 32): those after the prefix must be 0,
     and the digit the prefix ends in must have its remaining bits 0. */}}
{{- define "artex.hostBits" -}}
{{- $p := splitList "/" . -}}
{{- $hex := "" -}}
{{- if contains ":" (index $p 0) -}}
{{- $h := splitList "::" (lower (index $p 0)) -}}
{{- $l := splitList ":" (index $h 0) -}}
{{- $r := list -}}
{{- if gt (len $h) 1 -}}{{- $r = splitList ":" (index $h 1) -}}{{- end -}}
{{- $z := list -}}
{{- range until (int (sub 8 (add (len $l) (len $r)))) -}}{{- $z = append $z "" -}}{{- end -}}
{{- range concat $l $z $r -}}{{- $hex = print $hex (trunc -4 (print "0000" .)) -}}{{- end -}}
{{- else -}}
{{- range splitList "." (index $p 0) -}}{{- $hex = printf "%s%02x" $hex (atoi .) -}}{{- end -}}
{{- end -}}
{{- $bits := atoi (index $p 1) -}}
{{- if not (regexMatch (printf "^.{%d}%s0*$" (div $bits 4) (index (list "" "[08]" "[048c]" "[02468ace]") (mod $bits 4))) $hex) -}}true{{- end -}}
{{- end -}}

{{/* 2 to the power n, as a string. */}}
{{- define "artex.pow2" -}}
{{- $r := 1 -}}{{- range until (int .) -}}{{- $r = mul $r 2 -}}{{- end -}}{{- $r -}}
{{- end -}}

{{/* An IPv4 CIDR as "<masked address as an integer>/<prefix length>". */}}
{{- define "artex.v4" -}}
{{- $p := splitList "/" . -}}
{{- $o := splitList "." (index $p 0) -}}
{{- $bits := atoi (index $p 1) -}}
{{- $a := add (mul (atoi (index $o 0)) 16777216) (mul (atoi (index $o 1)) 65536) (mul (atoi (index $o 2)) 256) (atoi (index $o 3)) -}}
{{- $s := atoi (include "artex.pow2" (sub 32 $bits)) -}}
{{- printf "%d/%d" (mul (div $a $s) $s) $bits -}}
{{- end -}}

{{/* NAT64 form of an IPv4 CIDR, as nat64Prefix in sandbox/kube.go: the masked
     address in the low 32 bits of 64:ff9b::/96 (RFC 6052), prefix length 96
     plus the IPv4 one, written as netip.Prefix.String writes it. */}}
{{- define "artex.nat64" -}}
{{- $v := splitList "/" (include "artex.v4" .) -}}
{{- $a := atoi (index $v 0) -}}
{{- $hi := div $a 65536 -}}
{{- $lo := mod $a 65536 -}}
{{- $bits := add 96 (atoi (index $v 1)) -}}
{{- if $hi -}}{{ printf "64:ff9b::%x:%x/%d" $hi $lo $bits }}
{{- else if $lo -}}{{ printf "64:ff9b::%x/%d" $lo $bits }}
{{- else -}}{{ printf "64:ff9b::/%d" $bits }}{{- end -}}
{{- end -}}

{{/* The address lists NewKubernetesBackend (sandbox/kube.go) builds, from the
     same values, as JSON. "denied": the egress proxy's internet rule excepts
     DefaultProxyDeniedCIDRs, then each IPv4 entry of kubeNeverCIDRs, the
     cluster CIDRs and sandbox.proxyDeniedCIDRs not inside an earlier one.
     "never" (ARTEX_NEVER_CIDRS): no task scope opens kubeNeverCIDRs, the
     cluster CIDRs and the NAT64 form of each denied range. The backend also
     adds the kubernetes Service IP when no cluster CIDR holds it: list it in
     networkPolicy.apiServerCIDRs. */}}
{{- define "artex.sandboxRanges" -}}
{{- $never := list "0.0.0.0/8" "127.0.0.0/8" "169.254.0.0/16" "168.63.129.16/32" "100.100.100.200/32" "::/128" "::1/128" "::ffff:0.0.0.0/96" "fe80::/10" "fd00:ec2::254/128" "fd20:ce::254/128" -}}
{{- $never = concat $never (list "100.64.0.0/10" "fd7a:115c:a1e0::/48" "64:ff9b::6440:0/106" "2002:6440::/26") -}}
{{- $never = concat $never (splitList "," (include "artex.clusterCIDRs" .)) -}}
{{- $denied := list "0.0.0.0/8" "10.0.0.0/8" "100.64.0.0/10" "100.100.100.200/32" "127.0.0.0/8" "168.63.129.16/32" "169.254.0.0/16" "172.16.0.0/12" "192.168.0.0/16" "224.0.0.0/4" "240.0.0.0/4" -}}
{{- range $p := concat $never .Values.sandbox.proxyDeniedCIDRs -}}
{{- if not (contains ":" $p) -}}
{{- $pv := splitList "/" (include "artex.v4" $p) -}}
{{- $inside := false -}}
{{- range $denied -}}
{{- $dv := splitList "/" (include "artex.v4" .) -}}
{{- $s := atoi (include "artex.pow2" (sub 32 (atoi (index $dv 1)))) -}}
{{- if and (le (atoi (index $dv 1)) (atoi (index $pv 1))) (eq (div (atoi (index $pv 0)) $s) (div (atoi (index $dv 0)) $s)) -}}{{- $inside = true -}}{{- end -}}
{{- end -}}
{{- if not $inside -}}
{{- $a := atoi (index $pv 0) -}}
{{- $denied = append $denied (printf "%d.%d.%d.%d/%s" (div $a 16777216) (mod (div $a 65536) 256) (mod (div $a 256) 256) (mod $a 256) (index $pv 1)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- range $denied -}}{{- $never = append $never (include "artex.nat64" .) -}}{{- end -}}
{{- dict "never" $never "denied" $denied | toJson -}}
{{- end -}}

{{/* NetworkPolicy egress rule to the cluster DNS pods. */}}
{{- define "artex.dnsEgress" -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ .Values.sandbox.dns.namespace }}
      podSelector:
        matchLabels:
          {{- toYaml .Values.sandbox.dns.podLabels | nindent 10 }}
  ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
{{- end -}}

{{/* A string map as a CEL literal. The schema keeps quotes out of the
     values. */}}
{{- define "artex.celMap" -}}
{{- $l := list -}}
{{- range $k, $v := . -}}{{- $l = append $l (printf "'%s': '%s'" $k $v) -}}{{- end -}}
{{ "{" }}{{ join ", " $l }}{{ "}" }}
{{- end -}}
