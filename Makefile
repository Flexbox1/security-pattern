COMPOSE=docker compose -f deploy/compose/docker-compose.yml
.PHONY: secrets up down ps logs build k8s-up k8s-down screenshot

secrets:
	mkdir -p deploy/compose/secrets && cd deploy/compose/secrets && \
	openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out jwt_private_key.pem && \
	openssl rsa -pubout -in jwt_private_key.pem -out jwt_public_key.pem && \
	printf 'postgresql://app:app@postgres:5432/security' > db_dsn.txt && \
	printf 'dev-root-token' > kms_token.txt && chmod 600 *

up:
	$(COMPOSE) up -d --build && $(COMPOSE) ps
down:
	$(COMPOSE) down -v
ps:
	$(COMPOSE) ps
logs:
	$(COMPOSE) logs -f

build:
	for s in gateway authorization processing security audit; do docker build -t $$s:dev services/$$s; done

k8s-up: build
	kubectl config use-context docker-desktop
	kubectl apply -k deploy/k8s/base
	kubectl get pods -n security-pattern
k8s-down:
	kubectl delete -k deploy/k8s/base --ignore-not-found

screenshot:
	@clear; echo "=== Docker Compose ==="; $(COMPOSE) ps; echo; \
	echo "=== Kubernetes ==="; kubectl get pods,svc,networkpolicy,resourcequota -A | grep -v kube-system
