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
Resolve initContainer staging image.
*/}}
{{- define "cellglen.stageFilesImage" -}}
{{- printf "%s:%s" .Values.stageFilesImage.repository .Values.stageFilesImage.tag -}}
{{- end }}

{{/*
Controller Service FQDN URL for in-cluster node-agent controlPlaneUrl default.
*/}}
{{- define "cellglen.controllerDefaultURL" -}}
{{- printf "https://%s-controller.%s.svc.cluster.local:%v" (include "cellglen.fullname" .) .Release.Namespace .Values.controller.service.port -}}
{{- end }}

{{/*
Build a CellGlen checkpointstore.Config JSON object matching internal/checkpointstore/types.go.
Note: exported Go struct fields are capitalized except allowInsecureHttp.
Expects dict with "cfg" and "credentialsPath".
*/}}
{{- define "cellglen.checkpointStoreJson" -}}
{{- $c := .cfg -}}
{{- $obj := dict
  "Endpoint" $c.endpoint
  "Bucket" $c.bucket
  "Region" $c.region
  "CredentialsFile" .credentialsPath
  "MaxArchiveBytes" (int $c.maxArchiveBytes)
-}}
{{- if $c.prefix -}}
  {{- $_ := set $obj "Prefix" $c.prefix -}}
{{- end -}}
{{- if $c.caFile -}}
  {{- $_ := set $obj "CAFile" $c.caFile -}}
{{- end -}}
{{- if $c.addresses -}}
  {{- $_ := set $obj "Addresses" $c.addresses -}}
{{- end -}}
{{- if $c.preallocateMaterializedArchive -}}
  {{- $_ := set $obj "PreallocateMaterializedArchive" true -}}
{{- end -}}
{{- if $c.allowInsecureHttp -}}
  {{- $_ := set $obj "allowInsecureHttp" true -}}
{{- end -}}
{{- toJson $obj -}}
{{- end }}

{{/*
Render strict server.Config JSON for controller.json (internal/server/config.go).
*/}}
{{- define "cellglen.controller.configJson" -}}
{{- $c := .Values.controller -}}
{{- $cfg := $c.config -}}
{{- $wp := $c.workerProfile -}}
{{- $worker := dict
  "firecracker" $wp.firecracker
  "kernel" $wp.kernel
  "helper" $wp.helper
  "home" $wp.home
  "cpuCount" (int $wp.cpuCount)
  "memoryMB" (int $wp.memoryMB)
  "diskSizeMB" (int $wp.diskSizeMB)
  "operationTimeoutSeconds" (int $wp.operationTimeoutSeconds)
-}}
{{- if $wp.templateDir -}}
  {{- $_ := set $worker "templateDir" $wp.templateDir -}}
{{- end -}}
{{- $out := dict
  "listen" (printf "0.0.0.0:%v" $c.port)
  "dataDir" $cfg.dataDir
  "postgresDsnFile" "/var/run/cellglen/private/postgres.dsn"
  "templateId" .Values.cluster.defaultTemplateId
  "managementBodyTimeoutSeconds" (int $cfg.managementBodyTimeoutSeconds)
  "defaultTimeoutSeconds" (int $cfg.defaultTimeoutSeconds)
  "maxTimeoutSeconds" (int $cfg.maxTimeoutSeconds)
  "maxInstances" (int $cfg.maxInstances)
  "maxSnapshots" (int $cfg.maxSnapshots)
  "portMin" (int $cfg.portMin)
  "portMax" (int $cfg.portMax)
  "worker" $worker
  "apiKeySha256" $c.apiKeySha256
  "storageBindings" (default (list) $cfg.storageBindings)
  "defaultStorageBindingID" $cfg.defaultStorageBindingID
  "clusterId" .Values.cluster.id
  "controllerIdentity" $c.identity
  "tls" (dict
    "certFile" "/var/run/cellglen/private/tls/tls.crt"
    "keyFile" "/var/run/cellglen/private/tls/tls.key"
    "caFile" "/var/run/cellglen/private/tls/ca.crt"
  )
  "nodes" (default (list) $c.nodes)
  "nodeLeaseSeconds" (int $cfg.nodeLeaseSeconds)
-}}
{{- if $c.postgres.schema -}}
  {{- $_ := set $out "postgresSchema" $c.postgres.schema -}}
{{- end -}}
{{- if $c.postgres.tlsPolicy -}}
  {{- $_ := set $out "postgresTlsPolicy" $c.postgres.tlsPolicy -}}
{{- end -}}
{{- if $c.previousApiKeySha256 -}}
  {{- $_ := set $out "previousApiKeySha256" $c.previousApiKeySha256 -}}
{{- end -}}
{{- if $cfg.defaultStorageMode -}}
  {{- $_ := set $out "defaultStorageMode" $cfg.defaultStorageMode -}}
{{- end -}}
{{- if $cfg.placementProfile -}}
  {{- $_ := set $out "placementProfile" $cfg.placementProfile -}}
{{- end -}}
{{- if $cfg.nodeLabels -}}
  {{- $_ := set $out "nodeLabels" $cfg.nodeLabels -}}
{{- end -}}
{{- range $key := list "burstPressure" "writeGuard" "nodeFailover" -}}
  {{- if kindIs "map" (index $cfg $key) -}}
    {{- $_ := set $out $key (index $cfg $key) -}}
  {{- end -}}
{{- end -}}
{{- if $cfg.phaseTrace -}}
  {{- $_ := set $out "phaseTrace" true -}}
{{- end -}}
{{- $sandboxDomain := default .Values.cluster.sandboxDomain $cfg.sandboxDomain -}}
{{- if $sandboxDomain -}}
  {{- $_ := set $out "sandboxDomain" $sandboxDomain -}}
{{- end -}}
{{- $publicAppPorts := default .Values.cluster.publicAppPorts $cfg.publicAppPorts -}}
{{- if $publicAppPorts -}}
  {{- $_ := set $out "publicAppPorts" $publicAppPorts -}}
{{- end -}}
{{- if $c.checkpointStore.enabled -}}
  {{- $cs := fromJson (include "cellglen.checkpointStoreJson" (dict "cfg" $c.checkpointStore "credentialsPath" "/var/run/cellglen/private/checkpoint-store-credentials.json")) -}}
  {{- $_ := set $out "checkpointStore" $cs -}}
{{- end -}}
{{- if $c.templateBuild.enabled -}}
  {{- $tb := $c.templateBuild -}}
  {{- $tbStore := dict -}}
  {{- if $tb.store.localDir -}}
    {{- $_ := set $tbStore "localDir" $tb.store.localDir -}}
  {{- end -}}
  {{- if $tb.store.prefix -}}
    {{- $_ := set $tbStore "prefix" $tb.store.prefix -}}
  {{- end -}}
  {{- if $tb.store.s3.enabled -}}
    {{- $tbS3 := fromJson (include "cellglen.checkpointStoreJson" (dict "cfg" $tb.store.s3 "credentialsPath" "/var/run/cellglen/private/template-store-credentials.json")) -}}
    {{- $_ := set $tbStore "s3" $tbS3 -}}
  {{- end -}}
  {{- $tbObj := dict
    "enabled" true
    "backend" $tb.backend
    "workDir" $tb.workDir
    "store" $tbStore
    "maxConcurrentBuilds" (int $tb.maxConcurrentBuilds)
    "buildTimeoutSeconds" (int $tb.buildTimeoutSeconds)
    "maxDockerfileBytes" (int $tb.maxDockerfileBytes)
    "defaultCPUCount" (int $tb.defaultCPUCount)
    "defaultMemoryMB" (int $tb.defaultMemoryMB)
    "defaultDiskSizeMB" (int $tb.defaultDiskSizeMB)
    "maxCPUCount" (int $tb.maxCPUCount)
    "maxMemoryMB" (int $tb.maxMemoryMB)
    "maxDiskSizeMB" (int $tb.maxDiskSizeMB)
    "autoSyncNodes" $tb.autoSyncNodes
  -}}
  {{- if eq $tb.backend "firecracker" -}}
    {{- $fc := dict
      "helper" $tb.firecracker.helper
      "envd" $tb.firecracker.envd
      "source" $tb.firecracker.source
    -}}
    {{- if $tb.firecracker.containerRuntime -}}
      {{- $_ := set $fc "containerRuntime" $tb.firecracker.containerRuntime -}}
    {{- end -}}
    {{- if $tb.firecracker.slotMin -}}
      {{- $_ := set $fc "slotMin" (int $tb.firecracker.slotMin) -}}
    {{- end -}}
    {{- if $tb.firecracker.slotMax -}}
      {{- $_ := set $fc "slotMax" (int $tb.firecracker.slotMax) -}}
    {{- end -}}
    {{- if $tb.firecracker.group -}}
      {{- $_ := set $fc "group" $tb.firecracker.group -}}
    {{- end -}}
    {{- $_ := set $tbObj "firecracker" $fc -}}
  {{- end -}}
  {{- $_ := set $out "templateBuild" $tbObj -}}
{{- end -}}
{{- toPrettyJson $out -}}
{{- end }}

{{/*
Render strict datagateway.Config JSON for gateway.json (internal/datagateway/config.go).
*/}}
{{- define "cellglen.gateway.configJson" -}}
{{- $g := .Values.gateway -}}
{{- $out := dict
  "listen" (printf "0.0.0.0:%v" $g.port)
  "publicTls" (dict
    "certFile" "/var/run/cellglen/private/public-tls/tls.crt"
    "keyFile" "/var/run/cellglen/private/public-tls/tls.key"
  )
  "clusterId" .Values.cluster.id
  "gatewayIdentity" $g.identity
  "tls" (dict
    "certFile" "/var/run/cellglen/private/role-tls/tls.crt"
    "keyFile" "/var/run/cellglen/private/role-tls/tls.key"
    "caFile" "/var/run/cellglen/private/role-tls/ca.crt"
  )
  "nodes" (default (list) $g.nodes)
-}}
{{- $sandboxDomain := default .Values.cluster.sandboxDomain $g.config.sandboxDomain -}}
{{- if $sandboxDomain -}}
  {{- $_ := set $out "sandboxDomain" $sandboxDomain -}}
{{- end -}}
{{- $publicAppPorts := default .Values.cluster.publicAppPorts $g.config.publicAppPorts -}}
{{- if $publicAppPorts -}}
  {{- $_ := set $out "publicAppPorts" $publicAppPorts -}}
{{- end -}}
{{- toPrettyJson $out -}}
{{- end }}

{{/*
Render strict nodeagent.Config JSON for node.json (internal/nodeagent/config.go).
*/}}
{{- define "cellglen.nodeAgent.configJson" -}}
{{- $n := .Values.nodeAgent -}}
{{- $cfg := $n.config -}}
{{- $w := $n.worker -}}
{{- $nr := $n.nodeResources -}}
{{- $controlPlaneURL := default (include "cellglen.controllerDefaultURL" .) $cfg.controlPlaneUrl -}}
{{- $worker := dict
  "firecracker" $w.firecracker
  "kernel" $w.kernel
  "helper" $w.helper
  "home" $w.home
  "cpuCount" (int $w.cpuCount)
  "memoryMB" (int $w.memoryMB)
  "diskSizeMB" (int $w.diskSizeMB)
  "operationTimeoutSeconds" (int $w.operationTimeoutSeconds)
-}}
{{- if $w.templates -}}
  {{- $_ := set $worker "templates" $w.templates -}}
{{- else if $w.templateDir -}}
  {{- $_ := set $worker "templateDir" $w.templateDir -}}
{{- end -}}
{{- $nodeRes := dict
  "stateDir" $nr.stateDir
  "memoryPolicy" $nr.memoryPolicy
  "memoryPoolBytes" (int $nr.memoryPoolBytes)
-}}
{{- if $nr.startupCPUMilliPerVCPU -}}
  {{- $_ := set $nodeRes "startupCPUMilliPerVCPU" (int $nr.startupCPUMilliPerVCPU) -}}
{{- end -}}
{{- if $nr.startupMemoryPercent -}}
  {{- $_ := set $nodeRes "startupMemoryPercent" (int $nr.startupMemoryPercent) -}}
{{- end -}}
{{- if $nr.startupOverflow.enabled -}}
  {{- $_ := set $nodeRes "startupOverflow" (dict
    "mode" $nr.startupOverflow.mode
    "maxQueued" (int $nr.startupOverflow.maxQueued)
    "maxWaitSeconds" (int $nr.startupOverflow.maxWaitSeconds)
  ) -}}
{{- end -}}
{{- if $nr.runtimeCPU.enabled -}}
  {{- $_ := set $nodeRes "runtimeCPU" (dict
    "root" $nr.runtimeCPU.root
    "quotaUS" (int $nr.runtimeCPU.quotaUS)
    "periodUS" (int $nr.runtimeCPU.periodUS)
    "weight" (int $nr.runtimeCPU.weight)
  ) -}}
{{- end -}}
{{- if $nr.disk.enabled -}}
  {{- $_ := set $nodeRes "disk" (dict
    "root" $nr.disk.root
    "poolBytes" (int $nr.disk.poolBytes)
    "headroomBytes" (int $nr.disk.headroomBytes)
    "recoveryReserveBytes" (int $nr.disk.recoveryReserveBytes)
    "inodePool" (int $nr.disk.inodePool)
    "headroomInodes" (int $nr.disk.headroomInodes)
    "recoveryReserveInodes" (int $nr.disk.recoveryReserveInodes)
    "maxSandboxDiskBytes" (int $nr.disk.maxSandboxDiskBytes)
    "maxSandboxInodes" (int $nr.disk.maxSandboxInodes)
    "perSandboxHostInodes" (int $nr.disk.perSandboxHostInodes)
    "cacheBudgetBytes" (int $nr.disk.cacheBudgetBytes)
    "cacheBudgetInodes" (int $nr.disk.cacheBudgetInodes)
  ) -}}
{{- end -}}
{{- $out := dict
  "id" $n.nodeId
  "stateDir" $cfg.stateDir
  "listen" (printf "0.0.0.0:%v" $n.port)
  "controlPlaneUrl" $controlPlaneURL
  "controllerIdentity" .Values.controller.identity
  "clusterId" .Values.cluster.id
  "templateId" .Values.cluster.defaultTemplateId
  "tls" (dict
    "certFile" "/var/run/cellglen/private/tls/tls.crt"
    "keyFile" "/var/run/cellglen/private/tls/tls.key"
    "caFile" "/var/run/cellglen/private/tls/ca.crt"
  )
  "worker" $worker
  "nodeResources" $nodeRes
  "storageBindings" (default (list) $cfg.storageBindings)
  "heartbeatIntervalSeconds" (int $cfg.heartbeatIntervalSeconds)
  "managementBodyTimeoutSeconds" (int $cfg.managementBodyTimeoutSeconds)
  "portMin" (int $cfg.portMin)
  "portMax" (int $cfg.portMax)
  "maxInstances" (int $cfg.maxInstances)
  "maxSnapshots" (int $cfg.maxSnapshots)
-}}
{{- $gwIds := $cfg.dataGatewayIdentities -}}
{{- if and (empty $gwIds) .Values.gateway.enabled -}}
  {{- $gwIds = list .Values.gateway.identity -}}
{{- end -}}
{{- if $gwIds -}}
  {{- $_ := set $out "dataGatewayIdentities" $gwIds -}}
{{- end -}}
{{- if $cfg.httpPorts -}}
  {{- $_ := set $out "httpPorts" $cfg.httpPorts -}}
{{- end -}}
{{- $publicAppPorts := default .Values.cluster.publicAppPorts $cfg.publicAppPorts -}}
{{- if $publicAppPorts -}}
  {{- $_ := set $out "publicAppPorts" $publicAppPorts -}}
{{- end -}}
{{- if $cfg.autoPauseRetentionSeconds -}}
  {{- $_ := set $out "autoPauseRetentionSeconds" (int $cfg.autoPauseRetentionSeconds) -}}
{{- end -}}
{{- if $cfg.maxConcurrentGuestRequests -}}
  {{- $_ := set $out "maxConcurrentGuestRequests" (int $cfg.maxConcurrentGuestRequests) -}}
{{- end -}}
{{- if $n.checkpointStore.enabled -}}
  {{- $cs := fromJson (include "cellglen.checkpointStoreJson" (dict "cfg" $n.checkpointStore "credentialsPath" "/var/run/cellglen/private/checkpoint-store-credentials.json")) -}}
  {{- $_ := set $out "checkpointStore" $cs -}}
{{- end -}}
{{- if $n.templateStore.enabled -}}
  {{- $ts := dict -}}
  {{- if $n.templateStore.localDir -}}
    {{- $_ := set $ts "localDir" $n.templateStore.localDir -}}
  {{- end -}}
  {{- if $n.templateStore.prefix -}}
    {{- $_ := set $ts "prefix" $n.templateStore.prefix -}}
  {{- end -}}
  {{- if $n.templateStore.s3.enabled -}}
    {{- $tsS3 := fromJson (include "cellglen.checkpointStoreJson" (dict "cfg" $n.templateStore.s3 "credentialsPath" "/var/run/cellglen/private/template-store-credentials.json")) -}}
    {{- $_ := set $ts "s3" $tsS3 -}}
  {{- end -}}
  {{- $_ := set $out "templateStore" $ts -}}
  {{- if $n.templateStore.cacheDir -}}
    {{- $_ := set $out "templateCacheDir" $n.templateStore.cacheDir -}}
  {{- end -}}
{{- end -}}
{{- if $n.egressBroker.enabled -}}
  {{- $eb := $n.egressBroker -}}
  {{- $ebObj := dict -}}
  {{- if $eb.routes -}}
    {{- $_ := set $ebObj "routes" $eb.routes -}}
  {{- end -}}
  {{- if $eb.maxInFlightPerSlot -}}
    {{- $_ := set $ebObj "maxInFlightPerSlot" (int $eb.maxInFlightPerSlot) -}}
  {{- end -}}
  {{- if $eb.maxRequestBodyBytes -}}
    {{- $_ := set $ebObj "maxRequestBodyBytes" (int $eb.maxRequestBodyBytes) -}}
  {{- end -}}
  {{- if $eb.upstreamTimeoutSeconds -}}
    {{- $_ := set $ebObj "upstreamTimeoutSeconds" (int $eb.upstreamTimeoutSeconds) -}}
  {{- end -}}
  {{- if $eb.protectedPrefixes -}}
    {{- $_ := set $ebObj "protectedPrefixes" $eb.protectedPrefixes -}}
  {{- end -}}
  {{- if $eb.dynamicCAFile -}}
    {{- $_ := set $ebObj "dynamicCAFile" $eb.dynamicCAFile -}}
  {{- end -}}
  {{- if $eb.dynamicAllowedPrivateCIDRs -}}
    {{- $_ := set $ebObj "dynamicAllowedPrivateCIDRs" $eb.dynamicAllowedPrivateCIDRs -}}
  {{- end -}}
  {{- $_ := set $out "egressBroker" $ebObj -}}
{{- end -}}
{{- toPrettyJson $out -}}
{{- end }}
