FROM jenkins/jenkins:lts-jdk21
USER root
RUN apt-get update && apt-get install -y --no-install-recommends git python3 python3-cryptography ca-certificates && rm -rf /var/lib/apt/lists/*
USER jenkins
# Jenkins Pipeline, Git, and credential binding are installed; do not disable
# setup wizard, authentication, CSRF protection or script security.
RUN jenkins-plugin-cli --plugins workflow-aggregator git credentials-binding
COPY --chown=jenkins:jenkins Jenkinsfile.demo /opt/firmware/Jenkinsfile.demo
COPY --chown=jenkins:jenkins init.groovy.d/ /usr/share/jenkins/ref/init.groovy.d/
