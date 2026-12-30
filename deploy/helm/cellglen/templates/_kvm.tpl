{{/* In host-systemd mode the running helper's installed file is authoritative.
     Sidecar mode pins the same immutable policy for the daemon and agent. */}}
{{- define "cellglen.jailConfig" -}}
{{- $n := .Values.nodeAgent -}}
{{- $h := $n.vmmHelper -}}
{{- if not (or $h.controlAddresses $h.controlCIDRs) }}{{- fail "vmmHelper requires controlAddresses or controlCIDRs" -}}{{- end -}}
{{- $policy := pick $h "uidBase" "slots" "maxCaptureMiB" "maxDomainSetElements" "controlAddresses" "controlCIDRs" "nftBackend" "jailerMemoryMerge"
                       "vmmOOMScoreAdj" "networkRateLimit" "networkConnLimit" "driveRateLimit" -}}
{{/* Omission preserves the helper's defaults; false and zero are explicit opt-outs. */}}
{{- if kindIs "bool" $h.allowCredentialBroker }}{{- $_ := set $policy "allowCredentialBroker" $h.allowCredentialBroker -}}{{- end -}}
{{- if ne (toString $h.warmPool) "" }}{{- $_ := set $policy "warmPool" (atoi (toString $h.warmPool)) -}}{{- end -}}
{{- $_ := set $policy "nodeUID" (default $n.podSecurityContext.runAsUser $n.securityContext.runAsUser) -}}
{{- $_ := set $policy "home" $n.worker.home -}}
{{- $_ := set $policy "firecracker" $n.worker.firecracker -}}
{{- $_ := set $policy "kernel" $n.worker.kernel -}}
{{- $_ := set $policy "stateDir" $n.hostPaths.vmmStateDir -}}
{{- $_ := set $policy "cgroupRoot" $n.nodeResources.runtimeCPU.root -}}
{{- range $key := list "egress" "networkIPv6" "egressAudit" "credentialBrokerPorts" "netBackend" "jailerPath" -}}
  {{- with index $h $key }}{{- $_ := set $policy $key . -}}{{- end -}}
{{- end -}}
{{- toPrettyJson $policy -}}
{{- end -}}

{{- define "cellglen.jailConfigName" -}}
{{- printf "%s-vmm-helper-%s" (include "cellglen.fullname" .) (include "cellglen.jailConfig" . | sha256sum | trunc 16) -}}
{{- end -}}

{{- define "cellglen.kvmMounts" -}}
{{- $n := .root.Values.nodeAgent -}}
- name: vmm-helper-policy
  mountPath: /etc/cellglen/vmm-helper.json
  {{- if .sidecar }}
  subPath: vmm-helper.json
  {{- end }}
  readOnly: true
- name: vmm-helper-socket
  mountPath: {{ if or .sidecar (eq $n.vmmHelper.hostSocketType "Directory") }}{{ dir $n.vmmHelper.socketPath | quote }}{{ else }}{{ $n.vmmHelper.socketPath | quote }}{{ end }}
  readOnly: true
- name: dev-kvm
  mountPath: {{ $n.hostPaths.kvmDevice | quote }}
- name: vmm-state-dir
  mountPath: {{ $n.hostPaths.vmmStateDir | quote }}
- name: node-data-dir
  mountPath: {{ $n.hostPaths.nodeDataDir | quote }}
- name: opt-bin-dir
  mountPath: {{ $n.hostPaths.optBinDir | quote }}
  readOnly: true
{{- if or $n.nodeResources.runtimeCPU.enabled .psi }}
- name: cgroup-root
  mountPath: {{ $n.hostPaths.cgroupRoot | quote }}
  readOnly: {{ not $n.nodeResources.runtimeCPU.enabled }}
{{- end }}
{{- if and .worker $n.worker.sharedFS.enabled }}
{{- range $i, $export := $n.worker.sharedFS.exports }}
- name: shared-fs-{{ $i }}
  mountPath: {{ $export.hostPath | quote }}
  readOnly: {{ if hasKey $export "readOnly" }}{{ $export.readOnly }}{{ else }}true{{ end }}
{{- end }}
{{- end }}
{{- end -}}

{{/* Add a scratch volume only if no existing writable mount owns the path.
     Mutate the mount plan so the mount and volume are always emitted together. */}}
{{- define "cellglen.addScratchMounts" -}}
{{- $paths := dict -}}
{{- range $mount := .mounts -}}
  {{- $path := clean $mount.mountPath -}}
  {{- with get $paths $path -}}
    {{- fail (printf "%s mounts %s and %s at the same path %s" $.component .name $mount.name $path) -}}
  {{- end -}}
  {{- $_ := set $mount "mountPath" $path -}}
  {{- $_ := set $paths $path $mount -}}
{{- end -}}
{{- $scratch := list -}}
{{- if .kvm -}}
  {{- $tmp := default dict .root.Values.nodeAgent.tmpDir -}}
  {{- $scratch = append $scratch (dict "name" "kvm-tmp" "path" "/tmp" "emptyDir" (dict "sizeLimit" (default "2Gi" $tmp.sizeLimit))) -}}
{{- end -}}
{{- with .workDir -}}
  {{- $scratch = append $scratch (dict "name" "template-build-work" "path" (clean .) "emptyDir" (dict)) -}}
{{- end -}}
{{- range $scratch -}}
  {{- $path := .path -}}
  {{- with get $paths $path -}}
    {{- if .readOnly -}}
      {{- fail (printf "%s needs writable storage at %s, but mount %s is read-only" $.component $path .name) -}}
    {{- end -}}
  {{- else -}}
    {{- $mount := dict "name" .name "mountPath" $path -}}
    {{- $_ := set $paths $path $mount -}}
    {{- $_ := set $ "mounts" (append $.mounts $mount) -}}
    {{- $_ := set $ "volumes" (append $.volumes (pick . "name" "emptyDir")) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "cellglen.kvmVolumes" -}}
{{- $n := .root.Values.nodeAgent -}}
- name: vmm-helper-policy
  {{- if .sidecar }}
  configMap:
    name: {{ include "cellglen.jailConfigName" .root }}
    defaultMode: 0440
- name: helper-etc
  emptyDir: {medium: Memory, sizeLimit: 2Mi}
- name: vmm-helper-socket
  emptyDir: {medium: Memory, sizeLimit: 8Mi}
- name: run-netns
  hostPath:
    path: {{ default "/run/netns" $n.hostPaths.netnsDir | quote }}
    type: DirectoryOrCreate
  {{- else }}
  hostPath:
    path: {{ $n.vmmHelper.policyHostPath | quote }}
    type: File
- name: vmm-helper-socket
  hostPath:
    path: {{ if eq $n.vmmHelper.hostSocketType "Directory" }}{{ dir $n.vmmHelper.socketPath | quote }}{{ else }}{{ $n.vmmHelper.socketPath | quote }}{{ end }}
    type: {{ $n.vmmHelper.hostSocketType }}
  {{- end }}
- name: dev-kvm
  hostPath:
    path: {{ $n.hostPaths.kvmDevice | quote }}
    type: CharDevice
- name: vmm-state-dir
  hostPath:
    path: {{ $n.hostPaths.vmmStateDir | quote }}
    type: Directory
- name: node-data-dir
  hostPath:
    path: {{ $n.hostPaths.nodeDataDir | quote }}
    type: Directory
- name: opt-bin-dir
  hostPath:
    path: {{ $n.hostPaths.optBinDir | quote }}
    type: Directory
{{- if or .sidecar $n.nodeResources.runtimeCPU.enabled .psi }}
- name: cgroup-root
  hostPath:
    path: {{ $n.hostPaths.cgroupRoot | quote }}
    type: Directory
{{- end }}
{{- if and .worker $n.worker.sharedFS.enabled }}
{{- range $i, $export := $n.worker.sharedFS.exports }}
- name: shared-fs-{{ $i }}
  hostPath:
    path: {{ $export.hostPath | quote }}
    type: Directory
{{- end }}
{{- end }}
{{- end -}}
