{{/*
The name of the Secret that holds the connection properties of the database:
AUTHZ_POLICY_ADMIN_DATABASE_SECRET where it is set, and otherwise the Secret
that the DatabaseSecretClaim of database.yaml asks the DBaaS Operator to write.
*/}}
{{- define "authz-policy-admin.databaseSecret" -}}
{{- .Values.AUTHZ_POLICY_ADMIN_DATABASE_SECRET | default (printf "%s-postgresql-service-default-credentials" .Values.SERVICE_NAME) -}}
{{- end -}}
