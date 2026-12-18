# Trusted operator controller only. Never mount its socket/keys into build jobs.
ARG API_IMAGE=securesphere-integration-api:1.0.0
FROM docker@sha256:4e60c31615e83523afbb59773b25d055c0da9edcd5f80a4c6a6eebad49de1a25 AS docker-cli
FROM ${API_IMAGE}
USER 0:0
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx
USER 10001:0
HEALTHCHECK NONE
ENTRYPOINT ["python", "-m", "app.runner_server"]
