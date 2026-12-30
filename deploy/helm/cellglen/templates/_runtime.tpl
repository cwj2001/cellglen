{{/* Only the materializer sees kubelet symlinks. The init and continuous
     containers run as the serving UID and use the same projection and binary. */}}
{{- define "cellglen.sync" -}}
{{- $r := .role -}}
- name: {{ if .once }}stage-runtime-files{{ else }}secret-sync{{ end }}
  image: {{ include "cellglen.image" (dict "root" .root "override" $r.image) }}
  imagePullPolicy: {{ include "cellglen.imagePullPolicy" (dict "root" .root "override" $r.image) }}
  securityContext:
    {{- toYaml $r.securityContext | nindent 4 }}
  {{- if $r.useKubeNodeNameAsId }}
  env:
    - name: KUBE_NODE_NAME
      valueFrom:
        fieldRef:
          fieldPath: spec.nodeName
  {{- end }}
  args:
    - secret-sync
    - --source=/mnt/projected
    - --destination=/run/cellglen-runtime
    {{- if $r.useKubeNodeNameAsId }}
    - --node-id=$(KUBE_NODE_NAME)
    {{- end }}
    {{- if .once }}
    - --once
    {{- if $r.persistence }}
    - --data-dir=/mnt/controller-data/data
    {{- end }}
    {{- end }}
  resources:
    {{- toYaml .root.Values.secretSync.resources | nindent 4 }}
  volumeMounts:
    - name: projected
      mountPath: /mnt/projected
      readOnly: true
    - name: runtime-private
      mountPath: /run/cellglen-runtime
    {{- if and .once $r.persistence }}
    - name: controller-data
      mountPath: /mnt/controller-data
    {{- end }}
{{- end -}}

{{- define "cellglen.projectTLS" -}}
{{- $tls := .tls -}}
{{- if .managed -}}
  {{- $tls = dict "existingSecret" (include "cellglen.managedTLSSecret" .) "certKey" "tls.crt" "keyKey" "tls.key" -}}
  {{- if ne .role "gateway-public" }}{{- $_ := set $tls "caKey" "ca.crt" -}}{{- end -}}
{{- else if and .root.Values.certManager.enabled .root.Values.certManager.existingCASecret (eq .tls.existingSecret .root.Values.certManager.existingCASecret) -}}
  {{- fail "certManager.existingCASecret must be separate from role TLS Secrets" -}}
{{- end -}}
- secret:
    name: {{ $tls.existingSecret | quote }}
    items:
      - key: {{ $tls.certKey | quote }}
        path: private/{{ .dir }}/tls.crt
      - key: {{ $tls.keyKey | quote }}
        path: private/{{ .dir }}/tls.key
      {{- if $tls.caKey }}
      - key: {{ $tls.caKey | quote }}
        path: private/{{ .dir }}/ca.crt
      {{- end }}
{{- end -}}

{{- define "cellglen.projectKey" -}}
- secret:
    name: {{ required (printf "Secret name required for %s" .path) .name | quote }}
    items:
      - key: {{ required (printf "Secret key required for %s" .path) .key | quote }}
        path: private/{{ .path }}
{{- end -}}

{{- define "cellglen.ociFiles" -}}
{{- dict "caFile" "oci-registry-ca.pem" "credentialsFile" "oci-registry-credentials.json" | toJson -}}
{{- end -}}

{{- define "cellglen.runtimeVolumes" -}}
{{- $r := .role -}}
{{- $sm := .root.Values.monitoring.serviceMonitor -}}
{{- $cm := .root.Values.certManager -}}
- name: runtime-private
  emptyDir:
    medium: Memory
    sizeLimit: 16Mi
- name: projected
  projected:
    defaultMode: 0440
    sources:
      - configMap:
          name: {{ include "cellglen.fullname" .root }}-{{ .component }}-config
          items:
            - key: {{ .config }}.json
              path: config/{{ .config }}.json
      {{- if and $r.tls (not $r.tls.hostTlsDir) }}
      {{- include "cellglen.projectTLS" (dict "root" .root "role" .component "managed" $cm.enabled "tls" $r.tls "dir" "tls") | nindent 6 }}
      {{- end }}
      {{- if and $r.tcpTls $r.tcpTls.existingSecret }}
      {{- include "cellglen.projectTLS" (dict "root" .root "tls" $r.tcpTls "dir" "tcp-tls") | nindent 6 }}
      {{- end }}
      {{- if and .postgres (ne .component "node-agent") }}
      {{- $pg := merge (dict) $r.postgres .root.Values.controller.postgres }}
      {{- include "cellglen.projectKey" (dict "name" $pg.existingSecret "key" $pg.dsnKey "path" "postgres.dsn") | nindent 6 }}
      {{- end }}
      {{- if eq .component "gateway" }}
      {{- include "cellglen.projectTLS" (dict "root" .root "role" "gateway-public" "managed" (and $cm.enabled $cm.manageGatewayPublicTLS) "tls" $r.publicTls "dir" "public-tls") | nindent 6 }}
      {{- include "cellglen.projectTLS" (dict "root" .root "role" "gateway-role" "managed" $cm.enabled "tls" $r.roleTls "dir" "role-tls") | nindent 6 }}
      {{- if $sm.enabled }}
      {{- include "cellglen.projectKey" (dict "name" $sm.gatewayTokenSecret.name "key" $sm.gatewayTokenSecret.key "path" "metrics-token") | nindent 6 }}
      {{- end }}
      {{- else if eq .component "controller" }}
      {{- if and $sm.enabled $sm.controllerTokenSecret }}
      {{- include "cellglen.projectKey" (dict "name" $sm.controllerTokenSecret.name "key" $sm.controllerTokenSecret.key "path" "metrics-token") | nindent 6 }}
      {{- end }}
      {{- if not $r.apiKeySha256 }}
      - secret:
          name: {{ required "controller.apiKey.existingSecret required when no static hash is supplied" $r.apiKey.existingSecret | quote }}
          items:
            - key: {{ $r.apiKey.currentKey | quote }}
              path: api-key-sha256
      {{- with $r.apiKey.previousKey }}
      {{/* optional applies to the whole SecretProjection, not a KeyToPath. */}}
      - secret:
          name: {{ $r.apiKey.existingSecret | quote }}
          optional: true
          items:
            - key: {{ . | quote }}
              path: previous-api-key-sha256
      {{- end }}
      {{- end }}
      {{- if $r.secretsKey.enabled }}
      {{- include "cellglen.projectKey" (dict "name" $r.secretsKey.existingSecret "key" $r.secretsKey.key "path" "secrets.key") | nindent 6 }}
      {{- end }}
      {{- if $r.streamSigningKey.existingSecret }}
      {{- include "cellglen.projectKey" (dict "name" $r.streamSigningKey.existingSecret "key" $r.streamSigningKey.key "path" "stream-signing.key") | nindent 6 }}
      {{- end }}
      {{- $spawnKey := default dict $r.spawnCapabilityKey }}
      {{- if $spawnKey.existingSecret }}
      {{- include "cellglen.projectKey" (dict "name" $spawnKey.existingSecret "key" $spawnKey.key "path" "spawn-capability.key") | nindent 6 }}
      {{- if $spawnKey.previousKey }}
      {{- include "cellglen.projectKey" (dict "name" $spawnKey.existingSecret "key" $spawnKey.previousKey "path" "previous-spawn-capability.key") | nindent 6 }}
      {{- end }}
      {{- end }}
      {{- if $r.templateBuild.enabled }}
      {{- $oci := default dict $r.templateBuild.oci }}
      {{- if and (eq $r.templateBuild.backend "firecracker") (hasKey $r.templateBuild.firecracker "oci") }}
      {{- $oci = $r.templateBuild.firecracker.oci }}
      {{- end }}
      {{- range $field, $file := include "cellglen.ociFiles" . | fromJson }}
      {{- $ref := index $oci $field }}
      {{- if kindIs "map" $ref }}
      {{- include "cellglen.projectKey" (dict "name" $ref.existingSecret "key" $ref.key "path" $file) | nindent 6 }}
      {{- end }}
      {{- end }}
      {{- end }}
      {{- else if $r.dynamicRulesKey.existingSecret }}
      {{- include "cellglen.projectKey" (dict "name" $r.dynamicRulesKey.existingSecret "key" $r.dynamicRulesKey.key "path" "rules.key") | nindent 6 }}
      {{- end }}
      {{- if and $r.otlpHeaders $r.otlpHeaders.existingSecret }}
      {{- include "cellglen.projectKey" (dict "name" $r.otlpHeaders.existingSecret "key" $r.otlpHeaders.key "path" "otlp-headers.json") | nindent 6 }}
      {{- end }}
      {{- if and $r.checkpointStore $r.checkpointStore.enabled }}
      {{- include "cellglen.projectKey" (dict "name" $r.checkpointStore.existingCredentialsSecret "key" $r.checkpointStore.credentialsKey "path" "checkpoint-store-credentials.json") | nindent 6 }}
      {{- end }}
      {{- if and .store .store.s3.enabled }}
      {{- include "cellglen.projectKey" (dict "name" .store.s3.existingCredentialsSecret "key" .store.s3.credentialsKey "path" "template-store-credentials.json") | nindent 6 }}
      {{- end }}
{{- end -}}
