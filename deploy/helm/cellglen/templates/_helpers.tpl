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
{{- printf "https://%s-controller.%s.svc.cluster.local:%v" (include "cellglen.fullname" .) .Release.Namespace .Values.controller.service.port -}}
{{- end }}

{{/* Host-network and external agents cannot rely on pod selectors. */}}
{{- define "cellglen.nodeCIDRPeers" -}}
{{- $n := .Values.nodeAgent -}}
{{- if and (not .Values.networkPolicy.nodeCIDRs) (or (eq $n.vmmHelper.mode "sidecar") (not $n.enabled)) -}}
  {{- fail "networkPolicy.nodeCIDRs is required for sidecar or external nodes when networkPolicy.enabled is true" -}}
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

{{- define "cellglen.worker" -}}
{{- $w := pick . "firecracker" "kernel" "helper" "home" "cpuCount" "memoryMB" "diskSizeMB" "operationTimeoutSeconds" "baseStoreDir" "memBackend" -}}
{{- if .templates -}}
  {{- $_ := set $w "templates" .templates -}}
{{- else -}}
  {{- $_ := set $w "templateDir" .templateDir -}}
{{- end -}}
{{- with .balloon }}{{- $_ := set $w "balloon" . -}}{{- end -}}
{{- if and .sharedFS .sharedFS.enabled }}{{- $_ := set $w "sharedFS" .sharedFS -}}{{- end -}}
{{- toJson $w -}}
{{- end -}}

{{- define "cellglen.nodeResources" -}}
{{- include "cellglen.checkMemory" . -}}
{{- $r := .nodeResources -}}
{{- $out := pick $r "stateDir" "memoryPolicy" "memoryPoolBytes" "startupCPUMilliPerVCPU" "startupMemoryPercent" -}}
{{- range $name := list "startupOverflow" "runtimeCPU" "disk" -}}
  {{- $section := index $r $name -}}
  {{- if $section.enabled -}}
    {{- if eq $name "disk" -}}
      {{- range $key, $value := omit $section "enabled" "root" -}}
        {{- if not $value }}{{- fail (printf "nodeResources.disk.%s must be positive" $key) -}}{{- end -}}
      {{- end -}}
    {{- end -}}
    {{- $_ := set $out $name (omit $section "enabled") -}}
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
{{- with $cfg.maxConcurrentTCPTunnels }}{{- $_ := set $out "maxConcurrentTCPTunnels" . -}}{{- end -}}
{{- if $cfg.nodeRegistry.enabled }}{{- $_ := set $out "nodeRegistry" $cfg.nodeRegistry -}}{{- end -}}
{{- if $cfg.tcpListenAddr -}}
  {{- $_ := set $out "tcpTlsListen" $cfg.tcpListenAddr -}}
  {{- $_ := set $out "tcpDomain" (required "tcpListenAddr requires tcpDomain or sandboxDomain" (default $domain $cfg.tcpDomain)) -}}
  {{- if .role.tcpTls.existingSecret -}}
    {{- $_ := set $out "tcpTls" (omit (include "cellglen.roleTLS" "tcp-tls" | fromJson) "caFile") -}}
  {{- end -}}
{{- else if or $cfg.tcpDomain .role.tcpTls.existingSecret -}}
  {{- fail "tcpDomain and tcpTls require tcpListenAddr" -}}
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
{{- if $c.postgres.enabled -}}
  {{- if not (or $c.nodes $cfg.nodeRegistry.enabled) }}{{- fail "PostgreSQL controllers need static nodes or nodeRegistry.enabled" -}}{{- end -}}
  {{- include "cellglen.postgres" (dict "root" . "role" $c "out" $out) -}}
  {{- $_ := set $out "nodes" $c.nodes -}}
  {{- $_ := set $out "worker" (include "cellglen.worker" $c.workerProfile | fromJson) -}}
{{- else -}}
  {{- if or (ne (int $c.replicas) 1) $c.nodes $cfg.nodeRegistry.enabled $n.enabled .Values.gateway.enabled (ne $n.vmmHelper.mode "host-systemd") -}}
    {{- fail "embedded SQLite requires replicas: 1, controller.nodes: [], no registry, gateway or nodeAgent, and host-systemd" -}}
  {{- end -}}
  {{- $_ := set $out "worker" (include "cellglen.worker" $n.worker | fromJson) -}}
  {{- $_ := set $out "nodeResources" (include "cellglen.nodeResources" $n | fromJson) -}}
  {{- $_ := set $out "httpPorts" $n.config.httpPorts -}}
  {{- $_ := set $out "maxConcurrentGuestRequests" $n.config.maxConcurrentGuestRequests -}}
  {{- $_ := set $out "autoPauseRetentionSeconds" $n.config.autoPauseRetentionSeconds -}}
{{- end -}}
{{- if and $cfg.placementP2C (ne $cfg.placementProfile "capacity-v1") }}{{- fail "placementP2C requires placementProfile: capacity-v1" -}}{{- end -}}
{{- range $key := list "defaultStorageMode" "placementProfile" "placementP2C" "nodeLabels" "nodeTaints" "phaseTrace" "maxAsyncQueued" "maxConcurrentCreates" -}}
  {{- with index $cfg $key }}{{- $_ := set $out $key . -}}{{- end -}}
{{- end -}}
{{- range $key := list "burstPressure" "writeGuard" "nodeFailover" "checkpointGC" "eventSink" "volumes" -}}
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
{{- if $c.templateBuild.enabled -}}
  {{- if and (eq $c.templateBuild.backend "firecracker") (ne $n.vmmHelper.mode "host-systemd") -}}
    {{- fail "Firecracker templateBuild requires nodeAgent.vmmHelper.mode=host-systemd; the controller cannot access a node-agent sidecar socket" -}}
  {{- end -}}
  {{- if not $c.persistence.enabled }}{{- fail "templateBuild requires controller.persistence.enabled to recover interrupted builds" -}}{{- end -}}
  {{- $tb := omit $c.templateBuild "firecracker" "store" -}}
  {{- $_ := set $tb "store" (include "cellglen.templateStore" $c.templateBuild.store | fromJson) -}}
  {{- if eq $tb.backend "firecracker" -}}
    {{- $fc := omit $c.templateBuild.firecracker "balloon" -}}
    {{- with $c.templateBuild.firecracker.balloon }}{{- $_ := set $fc "balloon" . -}}{{- end -}}
    {{- $_ := set $tb "firecracker" $fc -}}
  {{- end -}}
  {{- $_ := set $out "templateBuild" $tb -}}
{{- end -}}
{{- toPrettyJson $out -}}
{{- end -}}

{{- define "cellglen.gateway.configJson" -}}
{{- $g := .Values.gateway -}}
{{- $out := dict "listen" (printf "0.0.0.0:%v" $g.port) "clusterId" .Values.cluster.id "gatewayIdentity" $g.identity
                "publicTls" (omit (include "cellglen.roleTLS" "public-tls" | fromJson) "caFile")
                "tls" (include "cellglen.roleTLS" "role-tls" | fromJson) "nodes" $g.nodes -}}
{{- include "cellglen.publicConfig" (dict "root" . "role" $g "out" $out) -}}
{{- if $g.config.nodeRegistry.enabled -}}
  {{- include "cellglen.postgres" (dict "root" . "role" $g "out" $out) -}}
{{- else if not $g.nodes -}}
  {{- fail "gateway needs static nodes or nodeRegistry.enabled" -}}
{{- end -}}
{{- if .Values.monitoring.serviceMonitor.enabled -}}
  {{- $sm := .Values.monitoring.serviceMonitor -}}
  {{- if eq $sm.apiKeySecret.name $sm.gatewayTokenSecret.name }}{{- fail "use a separate gateway metrics Secret, never the controller API key" -}}{{- end -}}
  {{- $_ := set $out "metricsTokenFile" "/run/cellglen-runtime/private/metrics-token" -}}
{{- end -}}
{{- toPrettyJson $out -}}
{{- end -}}

{{- define "cellglen.nodeAgent.configJson" -}}
{{- $n := .Values.nodeAgent -}}
{{- $cfg := $n.config -}}
{{- $out := pick $cfg "stateDir" "storageBindings" "heartbeatIntervalSeconds" "managementBodyTimeoutSeconds" "portMin" "portMax" "maxInstances" "maxSnapshots" -}}
{{- $_ := set $out "id" $n.nodeId -}}
{{- $_ := set $out "listen" (printf "0.0.0.0:%v" $n.port) -}}
{{- $_ := set $out "controlPlaneUrl" (default (include "cellglen.controllerDefaultURL" .) $cfg.controlPlaneUrl) -}}
{{- $_ := set $out "controllerIdentity" .Values.controller.identity -}}
{{- $_ := set $out "clusterId" .Values.cluster.id -}}
{{- $_ := set $out "templateId" .Values.cluster.defaultTemplateId -}}
{{- $_ := set $out "worker" (include "cellglen.worker" $n.worker | fromJson) -}}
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
{{- range $key := list "httpPorts" "maxAsyncQueued" "sharedChunkCacheBytes" "enableRangeUffdRestore" "autoPauseRetentionSeconds" "maxConcurrentGuestRequests" -}}
  {{- with index $cfg $key }}{{- $_ := set $out $key . -}}{{- end -}}
{{- end -}}
{{- range $key := list "psi" "tieredDemotion" "balloonReclaim" "conditions" "eventSink" -}}
  {{- if kindIs "map" (index $cfg $key) }}{{- $_ := set $out $key (index $cfg $key) -}}{{- end -}}
{{- end -}}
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
{{- toPrettyJson $out -}}
{{- end -}}
