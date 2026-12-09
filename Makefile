KUBE_CONTEXT := rancher-desktop

images:
	docker build -t nessus/oid4vc-issuer:dev .

infra:
	helm upgrade --kube-context=$(KUBE_CONTEXT) --install nessus-infra ./helm -f ./helm/values-infra.yaml

upgrade: images
	helm upgrade --kube-context=$(KUBE_CONTEXT) --install nessus-services ./helm -f ./helm/values-services.yaml
