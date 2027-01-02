{{/*
Expand the name of the chart.
*/}}
{{- define "cellglen.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "cellglen.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "cellglen.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "cellglen.labels" -}}
helm.sh/chart: {{ include "cellglen.chart" . }}
app.kubernetes.io/name: {{ include "cellglen.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/*
Component selector labels.
*/}}
{{- define "cellglen.componentSelectorLabels" -}}
app.kubernetes.io/name: {{ include "cellglen.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
Component full labels.
*/}}
{{- define "cellglen.componentLabels" -}}
{{ include "cellglen.labels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
ServiceAccount name.
*/}}
{{- define "cellglen.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "cellglen.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Resolve CellGlen container image.
Expects dict with "root" and "override" (map with repository, tag).
*/}}
{{- define "cellglen.image" -}}
{{- $repo := default .root.Values.image.repository .override.repository -}}
{{- $tag := default (default .root.Chart.AppVersion .root.Values.image.tag) .override.tag -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end }}

{{/*
Resolve container imagePullPolicy.
*/}}
{{- define "cellglen.imagePullPolicy" -}}
{{- default .root.Values.image.pullPolicy .override.pullPolicy -}}
{{- end }}

{{/*
Controller Service FQDN URL for in-cluster node-agent controlPlaneUrl default.
*/}}
{{- define "cellglen.controllerDefaultURL" -}}
{{- printf "https://%s:%v" (include "cellglen.serviceFQDN" (dict "root" . "component" "controller")) .Values.controller.service.port -}}
{{- end }}

{{- define "cellglen.serviceFQDN" -}}
{{- printf "%s-%s.%s.svc.cluster.local" (include "cellglen.fullname" .root) .component .root.Release.Namespace -}}
{{- end -}}

{{/* Keep the legacy config.nodeRegistry.enabled spelling for existing installs. */}}
{{- define "cellglen.gatewayDirectoryMode" -}}
{{- $g := .Values.gateway -}}
{{- if and (eq $g.nodeRegistry.mode "controller") (hasKey $g.extraConfig "directoryMode") (ne $g.extraConfig.directoryMode "controller") -}}
  {{- fail "controller-backed gateway cannot render a conflicting extraConfig.directoryMode" -}}
{{- end -}}
{{- default (default (ternary "postgres" "static" $g.config.nodeRegistry.enabled) $g.nodeRegistry.mode) $g.extraConfig.directoryMode -}}
{{- end -}}

{{- define "cellglen.controllerIdentities" -}}
{{- default (list (dict "commonName" .Values.controller.identity)) .Values.controller.config.controllerIdentities | toJson -}}
{{- end -}}

{{- define "cellglen.controlPlaneURLs" -}}
{{- default (list (include "cellglen.controllerDefaultURL" .)) .Values.controller.config.controlPlaneUrls | toJson -}}
{{- end -}}

{{- define "cellglen.metricsIdentity" -}}
{{- $controllerName := get (default dict .Values.controller.config.metricsIdentity) "commonName" -}}
{{- $nodeName := .Values.nodeAgent.config.metricsIdentity -}}
{{- if and .Values.certManager.enabled $controllerName $nodeName (ne $controllerName $nodeName) -}}
  {{- fail "cert-manager metrics Common Name must match controller.config.metricsIdentity and nodeAgent.config.metricsIdentity" -}}
{{- end -}}
{{- default (default .Values.certManager.metricsIdentity $controllerName) $nodeName -}}
{{- end -}}

{{- define "cellglen.telemetryConfig" -}}
{{- range $key := list "otlp" "sandboxMetrics" -}}
  {{- if kindIs "map" (index $.role.config $key) -}}
    {{- $_ := set $.out $key (deepCopy (index $.role.config $key)) -}}
  {{- end -}}
{{- end -}}
{{- if .role.otlpHeaders.existingSecret -}}
  {{- if not (kindIs "map" .out.otlp) }}{{- fail "otlpHeaders.existingSecret requires config.otlp" -}}{{- end -}}
  {{- if .out.otlp.headersFile }}{{- fail "configure only one of otlpHeaders.existingSecret or config.otlp.headersFile" -}}{{- end -}}
  {{- $_ := set .out.otlp "headersFile" "/run/cellglen-runtime/private/otlp-headers.json" -}}
{{- end -}}
{{- end -}}

{{- define "cellglen.certName" -}}
{{- $limit := int (sub 62 (len .suffix)) -}}
{{- printf "%s-%s" (include "cellglen.fullname" .root | trunc $limit | trimSuffix "-") .suffix -}}
{{- end -}}

{{- define "cellglen.managedTLSSecret" -}}
{{- include "cellglen.certName" (dict "root" .root "suffix" (printf "%s-cert" .role)) -}}
{{- end -}}

{{- define "cellglen.leafCertificate" -}}
{{- $secret := include "cellglen.managedTLSSecret" . -}}
{{- if eq .root.Values.certManager.existingCASecret $secret -}}
  {{- fail "certManager.existingCASecret must be separate from role TLS Secrets" -}}
{{- end -}}
{{- $sans := default dict .sans -}}
{{- $dns := default (list) $sans.dnsNames -}}
{{- if .service -}}
  {{- $fqdn := include "cellglen.serviceFQDN" (dict "root" .root "component" .service) -}}
  {{- $svc := printf "%s-%s" (include "cellglen.fullname" .root) .service -}}
  {{- $dns = concat $dns (list $svc (printf "%s.%s" $svc .root.Release.Namespace) (trimSuffix ".cluster.local" $fqdn) $fqdn) -}}
{{- end -}}
{{- with .config -}}
  {{- $domain := default $.root.Values.cluster.sandboxDomain .sandboxDomain -}}
  {{- with $domain }}{{- $dns = append $dns (printf "*.%s" .) -}}{{- end -}}
  {{- if .tcpListenAddr -}}
    {{- with .tcpDomain }}{{- $dns = append $dns (printf "*.%s" .) -}}{{- end -}}
  {{- end -}}
{{- end }}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: {{ $secret }}
  labels:
    {{- include "cellglen.labels" .root | nindent 4 }}
spec:
  secretName: {{ $secret }}
  {{- with .name }}
  {{- if gt (len .) 64 }}{{- fail "cert-manager Common Names must be at most 64 characters" }}{{- end }}
  commonName: {{ . | quote }}
  {{- end }}
  {{- if $dns }}
  dnsNames:
    {{- uniq $dns | toYaml | nindent 4 }}
  {{- end }}
  {{- with $sans.ipAddresses }}
  ipAddresses:
    {{- uniq . | toYaml | nindent 4 }}
  {{- end }}
  {{- with .uris }}
  uris:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  privateKey:
    algorithm: ECDSA
    size: 256
    rotationPolicy: Always
  usages:
    {{- prepend .usages "digital signature" | toYaml | nindent 4 }}
  issuerRef:
    name: {{ .issuer }}
    kind: Issuer
    group: cert-manager.io
{{- end -}}

{{/* A release-issued node key belongs to exactly one Kubernetes node. Add the
     name constraint to every existing term (terms are ORed by Kubernetes). */}}
{{- define "cellglen.nodeAffinity" -}}
{{- $n := .Values.nodeAgent -}}
{{- $affinity := deepCopy $n.affinity -}}
{{- if and .Values.certManager.enabled (not $n.tls.hostTlsDir) -}}
  {{- $name := default $n.nodeId .Values.certManager.nodeName -}}
  {{- if and $n.useKubeNodeNameAsId (ne $name $n.nodeId) -}}
    {{- fail "certManager.nodeName must match nodeAgent.nodeId when useKubeNodeNameAsId is enabled" -}}
  {{- end -}}
  {{- $node := default dict $affinity.nodeAffinity -}}
  {{- $required := default dict $node.requiredDuringSchedulingIgnoredDuringExecution -}}
  {{- $pin := dict "key" "metadata.name" "operator" "In" "values" (list $name) -}}
  {{- if hasKey $required "nodeSelectorTerms" -}}
    {{- range $term := $required.nodeSelectorTerms -}}
      {{- if or $term.matchFields $term.matchExpressions -}}
        {{- $_ := set $term "matchFields" (append (default (list) $term.matchFields) $pin) -}}
      {{- end -}}
    {{- end -}}
  {{- else -}}
    {{- $_ := set $required "nodeSelectorTerms" (list (dict "matchFields" (list $pin))) -}}
  {{- end -}}
  {{- $_ := set $node "requiredDuringSchedulingIgnoredDuringExecution" $required -}}
  {{- $_ := set $affinity "nodeAffinity" $node -}}
{{- end -}}
{{- toYaml $affinity -}}
{{- end -}}

{{/* Host-network and external agents cannot rely on pod selectors. */}}
{{- define "cellglen.nodeCIDRPeers" -}}
{{- if not .Values.networkPolicy.nodeCIDRs -}}
  {{- fail "networkPolicy.nodeCIDRs is required for host-network or external nodes when networkPolicy.enabled is true" -}}
{{- end -}}
{{- range .Values.networkPolicy.nodeCIDRs }}
- ipBlock:
    cidr: {{ . | quote }}
{{- end }}
{{- end -}}

{{/* Every worker pays the reserve, including an explicitly assigned pool. */}}
{{- define "cellglen.checkMemory" -}}
{{- $limits := .resources.limits | default dict -}}
{{- if hasKey $limits "memory" -}}
  {{- $q := toString $limits.memory -}}
  {{- if not (regexMatch `^\+?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+|[KMGTPE]i|[numkMGTPE])?$` $q) -}}
    {{- fail "invalid nodeAgent.resources.limits.memory quantity; use e.g. 16Gi or null" -}}
  {{- end -}}
  {{- $units := dict "Ki" 1024 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776 "Pi" 1125899906842624 "Ei" 1152921504606846976
                     "n" 1e-9 "u" 1e-6 "m" 0.001 "k" 1000 "M" 1e6 "G" 1e9 "T" 1e12 "P" 1e15 "E" 1e18 -}}
  {{- $unit := regexFind `([KMGTPE]i|[numkMGTPE])$` $q -}}
  {{- $bytes := mulf (float64 (trimSuffix $unit $q)) (default 1 (get $units $unit)) -}}
  {{- if or (le $bytes 4294967296.0) (gt (float64 .nodeResources.memoryPoolBytes) (subf $bytes 4294967296)) -}}
    {{- fail "nodeAgent.resources.limits.memory must exceed the 4Gi system reserve and cover memoryPoolBytes; use a larger limit or memory: null on dedicated nodes" -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{/* Only strip fields from the merged JSON, never from .Values. */}}
{{- define "cellglen.retiredField" -}}
{{- if and (kindIs "map" .object) (hasKey .object .field) -}}
  {{- if not (has (index .object .field) .allowed) -}}
    {{- fail (printf "%s.%s was removed in v0.9.2; %s" .path .field .advice) -}}
  {{- end -}}
  {{- if .strip }}{{- $_ := unset .object .field -}}{{- end -}}
{{- end -}}
{{- end -}}

{{- define "cellglen.retiredWorker" -}}
{{- include "cellglen.retiredField" (dict "object" .object "path" .path "strip" .strip
    "field" "sharedMemfd" "allowed" (list "" "off")
    "advice" "disable and drain SharedMemfd workloads before upgrading vmm-helper, then remove this setting or set it to \"off\"") -}}
{{- end -}}

{{- define "cellglen.retiredTemplateBuild" -}}
{{- if kindIs "map" .object -}}
  {{- include "cellglen.retiredField" (dict "object" .object.firecracker "path" (printf "%s.firecracker" .path) "strip" .strip
      "field" "baseRootfsDir" "allowed" (list "")
      "advice" "remove this setting and build a full root filesystem") -}}
  {{- if and (kindIs "string" .object.backend) (eq .object.backend "fake") -}}
    {{- fail (printf "%s.backend=fake was removed in v0.9.2; select firecracker or remote, or remove the retired setting" .path) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "cellglen.retiredBalloonReclaim" -}}
{{- include "cellglen.retiredField" (dict "object" .object "path" .path "strip" .strip
    "field" "enableFreePageReporting" "allowed" (list false)
    "advice" "remove this setting or set it to false") -}}
{{- end -}}

{{/* Retained chart inputs must be checked independently of the rendered topology.
     Disabled roles do not run the effective JSON checks, so check their overrides here. */}}
{{- define "cellglen.retiredValues" -}}
{{- $c := .Values.controller -}}
{{- $n := .Values.nodeAgent -}}
{{- include "cellglen.retiredWorker" (dict "object" $c.workerProfile "path" "controller.workerProfile") -}}
{{- include "cellglen.retiredWorker" (dict "object" $n.worker "path" "nodeAgent.worker") -}}
{{- include "cellglen.retiredTemplateBuild" (dict "object" $c.templateBuild "path" "controller.templateBuild") -}}
{{- include "cellglen.retiredBalloonReclaim" (dict "object" $n.config.balloonReclaim "path" "nodeAgent.config.balloonReclaim") -}}
{{- if not $c.enabled -}}
  {{- include "cellglen.retiredWorker" (dict "object" $c.extraConfig.worker "path" "controller.extraConfig.worker") -}}
  {{- include "cellglen.retiredTemplateBuild" (dict "object" $c.extraConfig.templateBuild "path" "controller.extraConfig.templateBuild") -}}
  {{- include "cellglen.retiredBalloonReclaim" (dict "object" $c.extraConfig.balloonReclaim "path" "controller.extraConfig.balloonReclaim") -}}
{{- end -}}
{{- if not $n.enabled -}}
  {{- include "cellglen.retiredWorker" (dict "object" $n.extraConfig.worker "path" "nodeAgent.extraConfig.worker") -}}
  {{- include "cellglen.retiredBalloonReclaim" (dict "object" $n.extraConfig.balloonReclaim "path" "nodeAgent.extraConfig.balloonReclaim") -}}
{{- end -}}
{{- end -}}

{{/* Execution roles use the same helper socket as their host mount and environment.
     A remote controller has only workerProfile, not a local execution socket. */}}
{{- define "cellglen.worker" -}}
{{- with (default .workerProfile .worker) -}}
{{- $w := pick . "firecracker" "kernel" "helper" "home" "cpuCount" "memoryMB" "diskSizeMB" "operationTimeoutSeconds" "baseStoreDir" "memBackend" "workloadPidsMax" -}}
{{- if kindIs "bool" .uffdHotset }}{{- $_ := set $w "uffdHotset" .uffdHotset -}}{{- end -}}
{{- with $.vmmHelper }}{{- $_ := set $w "helperSocket" .socketPath -}}{{- end -}}
{{- if .templates -}}
  {{- $_ := set $w "templates" .templates -}}
{{- else -}}
  {{- $_ := set $w "templateDir" .templateDir -}}
{{- end -}}
{{- with .balloon }}{{- $_ := set $w "balloon" . -}}{{- end -}}
{{- if and .sharedFS .sharedFS.enabled }}{{- $_ := set $w "sharedFS" .sharedFS -}}{{- end -}}
{{- toJson $w -}}
{{- end -}}
{{- end -}}

{{/* Validate the effective limit and leave the automatic budget implicit. */}}
{{- define "cellglen.normalizeWorkloadPidsMax" -}}
{{- if kindIs "map" .worker -}}
  {{- $extra := dict -}}
  {{- if kindIs "map" .extraWorker }}{{- $extra = .extraWorker -}}{{- end -}}
  {{/* Prefer an explicit override even if its value is zero or null. */}}
  {{- with pluck "workloadPidsMax" $extra .worker -}}
    {{- $raw := first . -}}
    {{- $err := printf "%s: worker.workloadPidsMax must be an integer (0 or 32..1048576)" $.role -}}
    {{- if not (or (typeIs "json.Number" $raw) (kindIs "float64" $raw) (kindIs "int64" $raw) (kindIs "int" $raw)) -}}
      {{- fail $err -}}
    {{- end -}}
    {{- $limit := float64 $raw -}}
    {{- if eq $limit 0.0 -}}
      {{- $_ := unset $.worker "workloadPidsMax" -}}
    {{- else if and (ge $limit 32.0) (le $limit 1048576.0) (eq $limit (floor $limit)) -}}
      {{- $_ := set $.worker "workloadPidsMax" (int $limit) -}}
    {{- else -}}
      {{- fail $err -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "cellglen.nodeResources" -}}
{{- include "cellglen.checkMemory" . -}}
{{- $r := .nodeResources -}}
{{- $startupWeight := int $r.runtimeCPU.startupWeight -}}
{{- if and (ne $startupWeight 0) (lt $startupWeight (int $r.runtimeCPU.weight)) -}}
  {{- fail "nodeAgent.nodeResources.runtimeCPU.startupWeight must be 0 or at least runtimeCPU.weight" -}}
{{- end -}}
{{- $out := pick $r "stateDir" "memoryPolicy" "memoryPoolBytes" "startupCPUMilliPerVCPU" "startupMemoryPercent" -}}
{{- range $name := list "startupOverflow" "runtimeCPU" "disk" -}}
  {{- $section := index $r $name -}}
  {{- if $section.enabled -}}
    {{- if eq $name "disk" -}}
      {{- range $key, $value := omit $section "enabled" "root" -}}
        {{- if not $value }}{{- fail (printf "nodeResources.disk.%s must be positive" $key) -}}{{- end -}}
      {{- end -}}
    {{- end -}}
    {{- $config := omit $section "enabled" -}}
    {{- if and (eq $name "runtimeCPU") (eq $startupWeight 0) -}}
      {{- $_ := unset $config "startupWeight" -}}
    {{- end -}}
    {{- $_ := set $out $name $config -}}
  {{- end -}}
{{- end -}}
{{- if kindIs "map" $r.diskIO -}}
  {{- if not $r.runtimeCPU.enabled }}{{- fail "nodeResources.diskIO requires runtimeCPU.enabled" -}}{{- end -}}
  {{- $_ := set $out "diskIO" $r.diskIO -}}
{{- end -}}
{{- if and (ne $r.memoryPolicy "measured-headroom") (not (has (int $r.startupMemoryPercent) (list 0 100))) -}}
  {{- fail "startupMemoryPercent below 100 requires measured-headroom" -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{/* Keep the original checkpointstore field spellings. Never serialize Secret selectors. */}}
{{- define "cellglen.checkpointStoreJson" -}}
{{- $c := .cfg -}}
{{- $out := dict "Endpoint" (required "S3 endpoint is required" $c.endpoint)
                 "Bucket" (required "S3 bucket is required" $c.bucket)
                 "Region" (required "S3 region is required" $c.region)
                 "MaxArchiveBytes" $c.maxArchiveBytes
                 "CredentialsFile" (printf "/run/cellglen-runtime/private/%s-store-credentials.json" .kind) -}}
{{- with $c.prefix }}{{- $_ := set $out "Prefix" . -}}{{- end -}}
{{- with $c.caFile }}{{- $_ := set $out "CAFile" . -}}{{- end -}}
{{- with $c.addresses }}{{- $_ := set $out "Addresses" . -}}{{- end -}}
{{- with $c.preallocateMaterializedArchive }}{{- $_ := set $out "PreallocateMaterializedArchive" . -}}{{- end -}}
{{- with $c.allowInsecureHttp }}{{- $_ := set $out "allowInsecureHttp" . -}}{{- end -}}
{{- with $c.parallelZstdWorkers }}{{- $_ := set $out "parallelZstdWorkers" . -}}{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{- define "cellglen.templateStore" -}}
{{- if eq (not (empty .localDir)) .s3.enabled }}{{- fail "configure exactly one template store: localDir or s3" -}}{{- end -}}
{{- $out := pick . "prefix" "localDir" -}}
{{- if .s3.enabled -}}
  {{- $_ := set $out "s3" (include "cellglen.checkpointStoreJson" (dict "cfg" .s3 "kind" "template") | fromJson) -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{- define "cellglen.postgres" -}}
{{- $pg := merge (dict) .role.postgres .root.Values.controller.postgres -}}
{{- $_ := set .out "postgresDsnFile" "/run/cellglen-runtime/private/postgres.dsn" -}}
{{- $_ := set .out "postgresSchema" $pg.schema -}}
{{- $_ := set .out "postgresTlsPolicy" $pg.tlsPolicy -}}
{{- end -}}

{{- define "cellglen.controller.postgresPool" -}}
{{- $open := 16 -}}
{{- range $field := list "maxOpenConns" "maxIdleConns" -}}
  {{- $key := printf "postgres%s" (title $field) -}}
  {{- if and (hasKey $.role.postgres $field) (hasKey $.role.config $key) -}}
    {{- fail (printf "set only one of controller.postgres.%s or controller.config.%s" $field $key) -}}
  {{- end -}}
  {{/* Honor extraConfig precedence by key presence, even for zero or null. */}}
  {{- $settings := concat (pluck $key $.role.extraConfig $.role.config) (pluck $field $.role.postgres) -}}
  {{- if $settings -}}
    {{- $dsn := first (pluck "postgresDsnFile" $.role.extraConfig $.out) -}}
    {{- if not (and (typeIs "string" $dsn) $dsn) -}}
      {{- fail (printf "controller %s requires postgresDsnFile" $key) -}}
    {{- end -}}
    {{/* Parsing the JSON token as an integer avoids coercing strings, booleans or fractions. */}}
    {{- $size := atoi (mustToJson (first $settings)) -}}
    {{- $lower := 4 -}}
    {{- $upper := 256 -}}
    {{- $fallback := 16 -}}
    {{- if eq $key "postgresMaxIdleConns" -}}
      {{- $lower = 1 -}}
      {{- $upper = $open -}}
      {{- $fallback = min 4 $open -}}
    {{- end -}}
    {{- if or (lt $size $lower) (gt $size $upper) -}}
      {{- fail (printf "controller %s must be an integer in %d..%d" $key $lower $upper) -}}
    {{- end -}}
    {{- if eq $key "postgresMaxOpenConns" -}}
      {{- $open = $size -}}
    {{- end -}}
    {{- if eq $size $fallback -}}
      {{/* Older controllers reject unknown JSON keys; leave their defaults implicit. */}}
      {{- $_ := unset $.out $key -}}
    {{- else -}}
      {{- $_ := set $.out $key $size -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{/* Go matches JSON fields case-insensitively; Helm merges by exact key. */}}
{{- define "cellglen.validatePostgresPoolKeys" -}}
{{- range $key, $_ := .extraConfig -}}
  {{- if and (ne $key "postgresDsnFile") (regexMatch "(?i)^postgresDsnFile$" $key) -}}
    {{- fail (printf "%s.extraConfig.%s must use the exact spelling postgresDsnFile" $.name $key) -}}
  {{- else if regexMatch "(?i)^postgresMax(Open|Idle)Conns$" $key -}}
    {{- if ne $.name "controller" -}}
      {{- fail (printf "%s.extraConfig.%s is controller-only" $.name $key) -}}
    {{- else if not (or (eq $key "postgresMaxOpenConns") (eq $key "postgresMaxIdleConns")) -}}
      {{- fail (printf "controller.extraConfig.%s must use the exact spelling postgresMaxOpenConns or postgresMaxIdleConns" $key) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "cellglen.roleTLS" -}}
{{- $base := printf "/run/cellglen-runtime/private/%s" . -}}
{{- dict "certFile" (printf "%s/tls.crt" $base) "keyFile" (printf "%s/tls.key" $base) "caFile" (printf "%s/ca.crt" $base) | toJson -}}
{{- end -}}

{{- define "cellglen.tcpPort" -}}
{{- $port := int (last (splitList ":" .config.tcpListenAddr)) -}}
{{- if or (lt $port 1) (gt $port 65535) (eq $port (int .port)) (eq $port (int .service.port)) -}}
  {{- fail "tcpListenAddr requires a distinct TCP port in 1..65535" -}}
{{- end -}}
{{- $port -}}
{{- end -}}

{{- define "cellglen.publicConfig" -}}
{{- $cfg := .role.config -}}
{{- $domain := default .root.Values.cluster.sandboxDomain $cfg.sandboxDomain -}}
{{- $out := .out -}}
{{- with $domain }}{{- $_ := set $out "sandboxDomain" . -}}{{- end -}}
{{- with (default .root.Values.cluster.publicAppPorts $cfg.publicAppPorts) }}{{- $_ := set $out "publicAppPorts" . -}}{{- end -}}
{{- with $cfg.allowedWebSocketOrigins }}{{- $_ := set $out "allowedWebSocketOrigins" . -}}{{- end -}}
{{- with $cfg.allowScopedPortCookie }}{{- $_ := set $out "allowScopedPortCookie" . -}}{{- end -}}
{{- with $cfg.scopedPortCookieSameSite }}{{- $_ := set $out "scopedPortCookieSameSite" . -}}{{- end -}}
{{- with $cfg.maxConcurrentTCPTunnels }}{{- $_ := set $out "maxConcurrentTCPTunnels" . -}}{{- end -}}
{{- if $cfg.nodeRegistry.enabled }}{{- $_ := set $out "nodeRegistry" $cfg.nodeRegistry -}}{{- end -}}
{{- if $cfg.tcpListenAddr -}}
  {{- $_ := set $out "tcpTlsListen" $cfg.tcpListenAddr -}}
  {{- $_ := set $out "tcpDomain" (required "tcpListenAddr requires tcpDomain or sandboxDomain" (default $domain $cfg.tcpDomain)) -}}
  {{- if .role.tcpTls.existingSecret -}}
    {{- $_ := set $out "tcpTls" (omit (include "cellglen.roleTLS" "tcp-tls" | fromJson) "caFile") -}}
  {{- end -}}
{{- else if .role.tcpTls.existingSecret -}}
  {{- fail "tcpTls requires tcpListenAddr" -}}
{{- else if $cfg.tcpPublicPort -}}
  {{- $_ := set $out "tcpDomain" (required "tcpPublicPort requires tcpDomain or sandboxDomain" (default $domain $cfg.tcpDomain)) -}}
{{- else if $cfg.tcpDomain -}}
  {{- fail "tcpDomain requires tcpListenAddr or tcpPublicPort" -}}
{{- end -}}
{{- with $cfg.tcpPublicPort -}}
  {{- $_ := set $out "tcpPublicPort" . -}}
{{- end -}}
{{- end -}}

{{- define "cellglen.drainLifecycle" -}}
{{- $c := .role -}}
{{- if ge (add $c.preStopSleepSeconds $c.shutdownDrainDelaySeconds) (int64 $c.terminationGracePeriodSeconds) -}}
  {{- fail (printf "%s.preStopSleepSeconds + %s.shutdownDrainDelaySeconds must be less than %s.terminationGracePeriodSeconds" .name .name .name) -}}
{{- end -}}
{{- if gt (int $c.preStopSleepSeconds) 0 -}}
lifecycle:
  preStop:
    exec:
      command:
        - cellglen
        - drain-wait
        - {{ printf "--duration=%vs" $c.preStopSleepSeconds | quote }}
{{- end -}}
{{- end -}}

{{- define "cellglen.controller.configJson" -}}
{{- $c := .Values.controller -}}
{{- $cfg := $c.config -}}
{{- $n := .Values.nodeAgent -}}
{{- $out := pick $cfg "dataDir" "managementBodyTimeoutSeconds" "defaultTimeoutSeconds" "maxTimeoutSeconds" "maxInstances" "maxSnapshots"
                    "portMin" "portMax" "nodeLeaseSeconds" "storageBindings" "defaultStorageBindingID" -}}
{{- $_ := set $out "listen" (printf "0.0.0.0:%v" $c.port) -}}
{{- $_ := set $out "clusterId" .Values.cluster.id -}}
{{- $_ := set $out "controllerIdentity" $c.identity -}}
{{- $_ := set $out "templateId" .Values.cluster.defaultTemplateId -}}
{{- $_ := set $out "tls" (include "cellglen.roleTLS" "tls" | fromJson) -}}
{{/* A projected hash replaces this deny-all digest before the server starts. */}}
{{- $_ := set $out "apiKeySha256" (default (repeat 64 "0") $c.apiKeySha256) -}}
{{- with $c.previousApiKeySha256 }}{{- $_ := set $out "previousApiKeySha256" . -}}{{- end -}}
{{- include "cellglen.publicConfig" (dict "root" . "role" $c "out" $out) -}}
{{- include "cellglen.telemetryConfig" (dict "role" $c "out" $out) -}}
{{- range $key := list "controlPlaneUrls" "controllerIdentities" "dataGatewayIdentities" "metricsIdentity" "metricsApiKeySha256" "metricsTokenFile"
                       "streamSigningKeyFile" "streamSigningKeyId"
                       "spawnCapabilityKeyFile" "previousSpawnCapabilityKeyFile" -}}
  {{- with index $cfg $key }}{{- $_ := set $out $key . -}}{{- end -}}
{{- end -}}
{{- if $c.streamSigningKey.existingSecret -}}
  {{- if $cfg.streamSigningKeyFile }}{{- fail "configure only one of controller.streamSigningKey.existingSecret or controller.config.streamSigningKeyFile" -}}{{- end -}}
  {{- $_ := set $out "streamSigningKeyFile" "/run/cellglen-runtime/private/stream-signing.key" -}}
{{- end -}}
{{- if $out.streamSigningKeyFile -}}
  {{- $_ := set $out "controlPlaneUrls" (include "cellglen.controlPlaneURLs" . | fromJsonArray) -}}
  {{- $_ := set $out "controllerIdentities" (include "cellglen.controllerIdentities" . | fromJsonArray) -}}
  {{- if and (not $out.dataGatewayIdentities) .Values.gateway.enabled -}}
    {{- $_ := set $out "dataGatewayIdentities" (list (dict "commonName" .Values.gateway.identity)) -}}
  {{- end -}}
{{- end -}}
{{- $spawnKey := default dict $c.spawnCapabilityKey -}}
{{- $directSpawnPaths := or $cfg.spawnCapabilityKeyFile $cfg.previousSpawnCapabilityKeyFile -}}
{{- $extraSpawnPaths := or (hasKey $c.extraConfig "spawnCapabilityKeyFile") (hasKey $c.extraConfig "previousSpawnCapabilityKeyFile") -}}
{{- if $spawnKey.existingSecret -}}
  {{- if or $directSpawnPaths $extraSpawnPaths -}}
    {{- fail "controller.spawnCapabilityKey.existingSecret cannot be combined with direct spawn capability key paths" -}}
  {{- end -}}
  {{- $_ := set $out "spawnCapabilityKeyFile" "/run/cellglen-runtime/private/spawn-capability.key" -}}
  {{- if $spawnKey.previousKey -}}
    {{- $_ := set $out "previousSpawnCapabilityKeyFile" "/run/cellglen-runtime/private/previous-spawn-capability.key" -}}
  {{- end -}}
{{- else if $spawnKey.previousKey -}}
  {{- fail "controller.spawnCapabilityKey.previousKey requires controller.spawnCapabilityKey.existingSecret" -}}
{{- else if and $directSpawnPaths $extraSpawnPaths -}}
  {{- fail "configure spawn capability key paths in only one of controller.config or controller.extraConfig" -}}
{{- end -}}
{{- if and .Values.certManager.enabled (not $out.metricsIdentity) -}}
  {{- $_ := set $out "metricsIdentity" (dict "commonName" (include "cellglen.metricsIdentity" .)) -}}
{{- end -}}
{{- if $c.postgres.enabled -}}
  {{- if not (or $c.nodes $cfg.nodeRegistry.enabled) }}{{- fail "PostgreSQL controllers need static nodes or nodeRegistry.enabled" -}}{{- end -}}
  {{- include "cellglen.postgres" (dict "root" . "role" $c "out" $out) -}}
  {{- $_ := set $out "nodes" $c.nodes -}}
  {{- $_ := set $out "worker" (include "cellglen.worker" $c | fromJson) -}}
{{- else -}}
  {{- if or (ne (int $c.replicas) 1) $c.nodes $cfg.nodeRegistry.enabled $n.enabled .Values.gateway.enabled (ne $n.vmmHelper.mode "host-systemd") -}}
    {{- fail "embedded SQLite requires replicas: 1, controller.nodes: [], no registry, gateway or nodeAgent, and host-systemd" -}}
  {{- end -}}
  {{- $_ := set $out "worker" (include "cellglen.worker" $n | fromJson) -}}
  {{- $_ := set $out "nodeResources" (include "cellglen.nodeResources" $n | fromJson) -}}
  {{- $_ := set $out "httpPorts" $n.config.httpPorts -}}
  {{- $_ := set $out "maxConcurrentGuestRequests" $n.config.maxConcurrentGuestRequests -}}
  {{- $_ := set $out "autoPauseRetentionSeconds" $n.config.autoPauseRetentionSeconds -}}
  {{- include "cellglen.executionPolicies" (dict "cfg" $n.config "out" $out) -}}
{{- end -}}
{{- if and $cfg.placementP2C (ne $cfg.placementProfile "capacity-v1") }}{{- fail "placementP2C requires placementProfile: capacity-v1" -}}{{- end -}}
{{- range $key := list "defaultStorageMode" "placementProfile" "placementP2C" "nodeLabels" "nodeTaints" "phaseTrace" "maxAsyncQueued" "maxConcurrentCreates" -}}
  {{- with index $cfg $key }}{{- $_ := set $out $key . -}}{{- end -}}
{{- end -}}
{{- range $key := list "burstPressure" "writeGuard" "nodeFailover" "checkpointGC" "eventSink" "volumes" "egress" -}}
  {{- if kindIs "map" (index $cfg $key) }}{{- $_ := set $out $key (index $cfg $key) -}}{{- end -}}
{{- end -}}
{{- if and $cfg.volumes $cfg.volumes.enabled -}}
  {{- if and $c.postgres.enabled (ne $cfg.volumes.backend "object") }}{{- fail "PostgreSQL volumes require backend: object" -}}{{- end -}}
  {{- if and (eq $cfg.volumes.backend "object") (not $c.checkpointStore.enabled) }}{{- fail "object volumes require controller.checkpointStore" -}}{{- end -}}
{{- end -}}
{{- if and (kindIs "map" $cfg.nodeFailover) (not $c.checkpointStore.enabled) }}{{- fail "nodeFailover requires controller.checkpointStore" -}}{{- end -}}
{{- if and $cfg.checkpointGC $cfg.checkpointGC.enabled (not $c.checkpointStore.enabled) }}{{- fail "checkpointGC requires controller.checkpointStore" -}}{{- end -}}
{{- if $c.checkpointStore.enabled -}}
  {{- $_ := set $out "checkpointStore" (include "cellglen.checkpointStoreJson" (dict "cfg" $c.checkpointStore "kind" "checkpoint") | fromJson) -}}
{{- end -}}
{{- $build := $c.templateBuild -}}
{{- if $build.enabled -}}
  {{- $remote := eq $build.backend "remote" -}}
  {{- if and (eq $build.backend "firecracker") (ne $n.vmmHelper.mode "host-systemd") -}}
    {{- fail "Firecracker templateBuild requires nodeAgent.vmmHelper.mode=host-systemd; the controller cannot access a node-agent sidecar socket" -}}
  {{- end -}}
  {{- if and (not $c.persistence.enabled) (not (and $c.postgres.enabled $remote)) -}}
    {{- fail "templateBuild requires controller.persistence.enabled to recover interrupted builds, except with the remote backend and PostgreSQL" -}}
  {{- end -}}
  {{- $tb := omit $build "firecracker" "oci" "remote" "store" "workDir" -}}
  {{- $_ := set $tb "store" (include "cellglen.templateStore" $build.store | fromJson) -}}
  {{- if hasKey $build "oci" -}}
    {{- include "cellglen.ociConfig" (dict "cfg" $build.oci "out" $tb) -}}
  {{- end -}}
  {{- with $build.workDir }}{{- $_ := set $tb "workDir" . -}}{{- end -}}
  {{- if $remote -}}
    {{- $_ := set $tb "remote" $build.remote -}}
  {{- else if eq $build.backend "firecracker" -}}
    {{- $fc := omit $build.firecracker "balloon" "oci" "baseRootfsDir" -}}
    {{- with $build.firecracker.balloon }}{{- $_ := set $fc "balloon" . -}}{{- end -}}
    {{- if hasKey $build.firecracker "oci" -}}
      {{- include "cellglen.ociConfig" (dict "cfg" $build.firecracker.oci "out" $fc) -}}
    {{- end -}}
    {{- $_ := set $tb "firecracker" $fc -}}
  {{- end -}}
  {{- $_ := set $out "templateBuild" $tb -}}
{{- end -}}
{{- include "cellglen.validatePostgresPoolKeys" (dict "name" "controller" "extraConfig" $c.extraConfig) -}}
{{- $out = mustMergeOverwrite $out (deepCopy $c.extraConfig) -}}
{{- include "cellglen.controller.postgresPool" (dict "role" $c "out" $out) -}}
{{- $sm := .Values.monitoring.serviceMonitor -}}
{{- if and $sm.enabled $sm.controllerTokenSecret -}}
  {{- if or $out.metricsApiKeySha256 $out.metricsTokenFile -}}
    {{- fail "monitoring.serviceMonitor.controllerTokenSecret cannot be combined with controller metricsApiKeySha256 or metricsTokenFile" -}}
  {{- end -}}
  {{- $_ := set $out "metricsTokenFile" "/run/cellglen-runtime/private/metrics-token" -}}
{{- else if and $out.metricsApiKeySha256 $out.metricsTokenFile -}}
  {{- fail "configure only one of controller metricsApiKeySha256 or metricsTokenFile" -}}
{{- end -}}
{{- include "cellglen.normalizeWorkloadPidsMax" (dict "worker" $out.worker "extraWorker" $c.extraConfig.worker "role" "controller") -}}
{{- include "cellglen.retiredWorker" (dict "object" $out.worker "path" "controller.extraConfig.worker" "strip" true) -}}
{{- include "cellglen.retiredTemplateBuild" (dict "object" $out.templateBuild "path" "controller.extraConfig.templateBuild" "strip" true) -}}
{{- include "cellglen.retiredBalloonReclaim" (dict "object" $out.balloonReclaim "path" "controller.extraConfig.balloonReclaim" "strip" true) -}}
{{- if and $out.previousSpawnCapabilityKeyFile (not $out.spawnCapabilityKeyFile) -}}
  {{- fail "controller previousSpawnCapabilityKeyFile requires spawnCapabilityKeyFile" -}}
{{- end -}}
{{- toPrettyJson $out -}}
{{- end -}}

{{- define "cellglen.ociConfig" -}}
{{- $cfg := deepCopy .cfg -}}
{{- range $field, $file := include "cellglen.ociFiles" . | fromJson -}}
  {{- if kindIs "map" (index $cfg $field) -}}
    {{- $_ := set $cfg $field (printf "/run/cellglen-runtime/private/%s" $file) -}}
  {{- end -}}
{{- end -}}
{{- $_ := set .out "oci" $cfg -}}
{{- end -}}

{{- define "cellglen.gateway.configJson" -}}
{{- $g := .Values.gateway -}}
{{- $mode := include "cellglen.gatewayDirectoryMode" . -}}
{{- $out := dict "listen" (printf "0.0.0.0:%v" $g.port) "clusterId" .Values.cluster.id "gatewayIdentity" $g.identity
                "publicTls" (omit (include "cellglen.roleTLS" "public-tls" | fromJson) "caFile")
                "tls" (include "cellglen.roleTLS" "role-tls" | fromJson) "nodes" $g.nodes -}}
{{- include "cellglen.publicConfig" (dict "root" . "role" $g "out" $out) -}}
{{- $_ := unset $out "nodeRegistry" -}}
{{- with $g.nodeRegistry.mode }}{{- $_ := set $out "directoryMode" . -}}{{- end -}}
{{- if eq $mode "postgres" -}}
  {{- include "cellglen.postgres" (dict "root" . "role" $g "out" $out) -}}
  {{- $_ := set $out "nodeRegistry" (mustMergeOverwrite (deepCopy $g.config.nodeRegistry) (dict "enabled" true)) -}}
{{- else if eq $mode "controller" -}}
  {{- $_ := set $out "nodes" (list) -}}
  {{- $_ := set $out "controlPlaneUrls" (default (include "cellglen.controlPlaneURLs" . | fromJsonArray) $g.config.controlPlaneUrls) -}}
  {{- $_ := set $out "controllerIdentities" (default (include "cellglen.controllerIdentities" . | fromJsonArray) $g.config.controllerIdentities) -}}
  {{- $_ := set $out "streamVerifyKeys" $g.config.streamVerifyKeys -}}
{{- else if ne $mode "static" -}}
  {{- fail "gateway directory mode must be static, postgres, or controller" -}}
{{- end -}}
{{- if .Values.monitoring.serviceMonitor.enabled -}}
  {{- $sm := .Values.monitoring.serviceMonitor -}}
  {{- if or (eq $sm.apiKeySecret.name $sm.gatewayTokenSecret.name) (and $sm.controllerTokenSecret (eq $sm.controllerTokenSecret.name $sm.gatewayTokenSecret.name)) -}}
    {{- fail "use a separate gateway metrics Secret, never the controller API key or scrape token" -}}
  {{- end -}}
  {{- $_ := set $out "metricsTokenFile" "/run/cellglen-runtime/private/metrics-token" -}}
{{- end -}}
{{- include "cellglen.validatePostgresPoolKeys" (dict "name" "gateway" "extraConfig" $g.extraConfig) -}}
{{- $out = mustMergeOverwrite $out (deepCopy $g.extraConfig) -}}
{{- if eq $mode "controller" -}}
  {{- if or $out.nodes (hasKey $out "nodeRegistry") (hasKey $out "postgresDsnFile") (hasKey $out "postgresSchema") (hasKey $out "postgresTlsPolicy") -}}
    {{- fail "controller-backed gateway cannot render static nodes, nodeRegistry, or PostgreSQL configuration" -}}
  {{- end -}}
  {{- if not (and $out.streamVerifyKeys $out.controlPlaneUrls $out.controllerIdentities) -}}
    {{- fail "controller-backed gateway requires controlPlaneUrls, controllerIdentities, and streamVerifyKeys" -}}
  {{- end -}}
{{- else if and (eq $mode "static") (not $out.nodes) -}}
  {{- fail "static gateway requires gateway.nodes" -}}
{{- end -}}
{{- toPrettyJson $out -}}
{{- end -}}

{{/* Embedded and standalone execution consume the same nodeAgent.config values. */}}
{{- define "cellglen.executionPolicies" -}}
{{- $cfg := .cfg -}}
{{- $out := .out -}}
{{- with $cfg.enableRangeUffdRestore }}{{- $_ := set $out "enableRangeUffdRestore" . -}}{{- end -}}
{{- if kindIs "map" $cfg.tieredDemotion -}}
  {{- $_ := set $out "tieredDemotion" $cfg.tieredDemotion -}}
{{- end -}}
{{- if kindIs "map" $cfg.balloonReclaim -}}
  {{- $_ := set $out "balloonReclaim" (omit $cfg.balloonReclaim "enableFreePageReporting") -}}
{{- end -}}
{{- with $cfg.standbyPool -}}
  {{- if .enabled -}}
    {{- $seen := dict -}}
    {{- $remaining := int64 .maxTotalStandbys -}}
    {{- range .templates -}}
      {{- if hasKey $seen .templateId -}}
        {{- fail (printf "nodeAgent.config.standbyPool has duplicate templateId %q" .templateId) -}}
      {{- end -}}
      {{- $_ := set $seen .templateId true -}}
      {{- $remaining = sub $remaining .targetCount -}}
      {{- if lt $remaining 0 -}}
        {{- fail "nodeAgent.config.standbyPool total targetCount exceeds maxTotalStandbys" -}}
      {{- end -}}
    {{- end -}}
    {{- $_ := set $out "standbyPool" . -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "cellglen.nodeAgent.configJson" -}}
{{- $n := .Values.nodeAgent -}}
{{- $cfg := $n.config -}}
{{- $out := pick $cfg "stateDir" "storageBindings" "heartbeatIntervalSeconds" "managementBodyTimeoutSeconds" "portMin" "portMax" "maxInstances" "maxSnapshots"
                       "phaseTrace" "templateCacheMaxBytes" "unexpectedExitSweepSeconds" -}}
{{- $_ := set $out "id" $n.nodeId -}}
{{- $_ := set $out "listen" (printf "0.0.0.0:%v" $n.port) -}}
{{- $urls := $cfg.controlPlaneUrls -}}
{{- if not $cfg.controlPlaneUrl -}}
  {{- $urls = default .Values.controller.config.controlPlaneUrls $urls -}}
{{- end -}}
{{- if $urls -}}
  {{- $_ := set $out "controlPlaneUrls" $urls -}}
  {{- if and $cfg.controlPlaneUrl (ne $cfg.controlPlaneUrl (first $urls)) -}}
    {{- fail "nodeAgent.config.controlPlaneUrl must match the first controlPlaneUrls entry" -}}
  {{- end -}}
  {{- $_ := set $out "controlPlaneUrl" (first $urls) -}}
{{- else -}}
  {{- $_ := set $out "controlPlaneUrl" (default (include "cellglen.controllerDefaultURL" .) $cfg.controlPlaneUrl) -}}
{{- end -}}
{{- $_ := set $out "controllerIdentity" .Values.controller.identity -}}
{{- with (default .Values.controller.config.controllerIdentities $cfg.controllerIdentities) }}{{- $_ := set $out "controllerIdentities" . -}}{{- end -}}
{{- with $cfg.streamVerifyKeys }}{{- $_ := set $out "streamVerifyKeys" . -}}{{- end -}}
{{- if or $cfg.metricsIdentity .Values.certManager.enabled -}}
  {{- $_ := set $out "metricsIdentity" (include "cellglen.metricsIdentity" .) -}}
{{- end -}}
{{- include "cellglen.telemetryConfig" (dict "role" $n "out" $out) -}}
{{- $_ := set $out "clusterId" .Values.cluster.id -}}
{{- $_ := set $out "templateId" .Values.cluster.defaultTemplateId -}}
{{- $_ := set $out "worker" (include "cellglen.worker" $n | fromJson) -}}
{{- $_ := set $out "nodeResources" (include "cellglen.nodeResources" $n | fromJson) -}}
{{- $tls := include "cellglen.roleTLS" "tls" | fromJson -}}
{{- if $n.tls.hostTlsDir -}}
  {{- $tls = dict "certFile" (printf "/mnt/node-tls/%s" $n.tls.certKey) "keyFile" (printf "/mnt/node-tls/%s" $n.tls.keyKey) "caFile" (printf "/mnt/node-tls/%s" $n.tls.caKey) -}}
{{- end -}}
{{- $_ := set $out "tls" $tls -}}
{{- if $cfg.dataGatewayIdentities -}}
  {{- $_ := set $out "dataGatewayIdentities" $cfg.dataGatewayIdentities -}}
{{- else if .Values.gateway.enabled -}}
  {{- $_ := set $out "dataGatewayIdentities" (list .Values.gateway.identity) -}}
{{- end -}}
{{- with (default .Values.cluster.publicAppPorts $cfg.publicAppPorts) -}}
  {{- range . -}}
    {{- if not (has . $cfg.httpPorts) }}{{- fail "nodeAgent publicAppPorts must be declared in nodeAgent.config.httpPorts" -}}{{- end -}}
  {{- end -}}
  {{- $_ := set $out "publicAppPorts" . -}}
{{- end -}}
{{- range $key := list "httpPorts" "maxAsyncQueued" "sharedChunkCacheBytes" "autoPauseRetentionSeconds" "maxConcurrentGuestRequests" -}}
  {{- with index $cfg $key }}{{- $_ := set $out $key . -}}{{- end -}}
{{- end -}}
{{- range $key := list "psi" "conditions" "eventSink" -}}
  {{- if kindIs "map" (index $cfg $key) }}{{- $_ := set $out $key (index $cfg $key) -}}{{- end -}}
{{- end -}}
{{- include "cellglen.executionPolicies" (dict "cfg" $cfg "out" $out) -}}
{{- if kindIs "map" $cfg.volumes -}}
  {{- $vol := pick $cfg.volumes "backend" "catalogMode" "maxTotalBytes" "objectPrefix" -}}
  {{- if eq $vol.backend "object" -}}
    {{- if not $n.checkpointStore.enabled }}{{- fail "object volumes require nodeAgent.checkpointStore" -}}{{- end -}}
    {{- $_ := set $vol "catalogMode" (default "controller" $vol.catalogMode) -}}
  {{- end -}}
  {{- $_ := set $out "volumes" $vol -}}
{{- end -}}
{{- if $n.checkpointStore.enabled -}}
  {{- $_ := set $out "checkpointStore" (include "cellglen.checkpointStoreJson" (dict "cfg" $n.checkpointStore "kind" "checkpoint") | fromJson) -}}
{{- end -}}
{{- if $n.templateStore.enabled -}}
  {{- $_ := set $out "templateStore" (include "cellglen.templateStore" $n.templateStore | fromJson) -}}
  {{- with $n.templateStore.cacheDir }}{{- $_ := set $out "templateCacheDir" . -}}{{- end -}}
{{- end -}}
{{- if $n.egressBroker.enabled -}}
  {{- $broker := omit $n.egressBroker "enabled" "credentialProvider" -}}
  {{- with $n.egressBroker.credentialProvider }}{{- $_ := set $broker "credentialProvider" . -}}{{- end -}}
  {{- $_ := set $out "egressBroker" $broker -}}
{{- end -}}
{{- if $n.dynamicRulesKey.existingSecret }}{{- $_ := set $out "dynamicRulesKeyFile" "/run/cellglen-runtime/private/rules.key" -}}{{- end -}}
{{- include "cellglen.validatePostgresPoolKeys" (dict "name" "nodeAgent" "extraConfig" $n.extraConfig) -}}
{{- $out = mustMergeOverwrite $out (deepCopy $n.extraConfig) -}}
{{- include "cellglen.normalizeWorkloadPidsMax" (dict "worker" $out.worker "extraWorker" $n.extraConfig.worker "role" "nodeAgent") -}}
{{- include "cellglen.retiredWorker" (dict "object" $out.worker "path" "nodeAgent.extraConfig.worker" "strip" true) -}}
{{- include "cellglen.retiredBalloonReclaim" (dict "object" $out.balloonReclaim "path" "nodeAgent.extraConfig.balloonReclaim" "strip" true) -}}
{{- with $out.nodeResources -}}
  {{- with .runtimeCPU -}}
    {{- $effStartup := int (default 0 (index . "startupWeight")) -}}
    {{- $effWeight := int (default 0 (index . "weight")) -}}
    {{- if and (ne $effStartup 0) (lt $effStartup $effWeight) -}}
      {{- fail "effective nodeResources.runtimeCPU.startupWeight must be 0 or at least runtimeCPU.weight" -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- with $out.volumes -}}
  {{- if or (eq .catalogMode "postgres") (hasKey . "postgresDsnFile") (hasKey . "postgresSchema") (hasKey . "postgresTlsPolicy") -}}
    {{- fail "node-agent volumes cannot use direct PostgreSQL access; use the controller catalog" -}}
  {{- end -}}
  {{- if eq .backend "object" -}}
    {{- if gt (float64 .maxTotalBytes) 0.0 -}}
      {{- fail "node-agent volumes.maxTotalBytes is only supported with backend: local" -}}
    {{- end -}}
    {{- if eq .catalogMode "local-sqlite" -}}
      {{- fail "node-agent object volumes cannot use catalogMode: local-sqlite; use the controller catalog" -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- toPrettyJson $out -}}
{{- end -}}
