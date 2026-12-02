// VulnScan Pro - DevSecOps CI/CD pipeline
//
// Jenkins credentials required (Manage Jenkins -> Credentials -> Global):
//   dockerhub-creds        (Username with password)  DockerHub username + ACCESS TOKEN
//   kubeconfig-vulnscan    (Secret file)             copy of /etc/rancher/k3s/k3s.yaml from the EC2 host
// Job type: Pipeline -> "Pipeline script from SCM" (Git, branch */main).
// Webhook: GitHub repo -> Settings -> Webhooks -> http://<EC2-IP>:8080/github-webhook/ (application/json, push event)

pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '20'))
    }

    triggers { githubPush() }

    parameters {
        string(name: 'DOCKERHUB_REPO', defaultValue: 'ravi12t/vuln-scanner', description: 'DockerHub repository')
        string(name: 'TRIVY_SEVERITY_GATE', defaultValue: 'CRITICAL,HIGH', description: 'Severities that fail the build (fixable vulnerabilities only)')
        booleanParam(name: 'DEPLOY_TO_K8S', defaultValue: true, description: 'Run the Kubernetes deploy stage')
    }

    environment {
        K8S_NS = 'vulnscan'
    }

    stages {

        stage('Checkout') {
            steps {
                checkout scm
                script {
                    // computed after checkout so the tag is always the real commit SHA
                    env.IMAGE_TAG = sh(returnStdout: true, script: 'git rev-parse --short=7 HEAD').trim()
                    env.IMAGE     = "${params.DOCKERHUB_REPO}:${env.IMAGE_TAG}"
                }
                echo "Building ${env.IMAGE}"
            }
        }

        stage('Unit Tests - pytest') {
            steps {
                // runs in a throw-away python:3.12 container, so the Jenkins host needs no Python setup
                sh '''
                    docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e SECRET_KEY=test-only \
                      -v "$PWD":/app -w /app python:3.12-slim \
                      sh -c "pip install --quiet --user -r requirements-dev.txt && python -m pytest --cov=. --cov-report=xml --junitxml=pytest-report.xml -v -p no:cacheprovider"
                '''
            }
            post {
                always { junit allowEmptyResults: true, testResults: 'pytest-report.xml' }
            }
        }

        stage('SAST - Bandit') {
            steps {
                // report is always produced; the build fails only on HIGH severity findings
                sh '''
                    docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
                      -v "$PWD":/src -w /src python:3.12-slim \
                      sh -c "pip install --quiet --user bandit && \
                             (python -m bandit -r app.py scanner_core.py security.py scan_store.py metrics.py -f json -o bandit-report.json || true) && \
                             python -m bandit -r app.py scanner_core.py security.py scan_store.py metrics.py -lll -q"
                '''
            }
        }

        stage('Docker Build') {
            steps {
                sh 'docker build -t "$IMAGE" -t "$DOCKERHUB_REPO:latest" .'
            }
        }

        stage('Trivy Image Security Scan') {
            steps {
                sh '''
                    mkdir -p trivy-cache
                    # 1) full report for the security assessment (never fails the build)
                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
                      -v "$PWD/trivy-cache":/root/.cache/ -v "$PWD":/out aquasec/trivy:latest image \
                      --severity HIGH,CRITICAL --ignore-unfixed --no-progress \
                      --format json --output /out/trivy-report.json "$IMAGE"
                    # 2) the gate: fails the build if a fixable vulnerability of the chosen severity exists
                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
                      -v "$PWD/trivy-cache":/root/.cache/ aquasec/trivy:latest image \
                      --severity "$TRIVY_SEVERITY_GATE" --ignore-unfixed --exit-code 1 \
                      --no-progress --format table "$IMAGE"
                '''
            }
        }

        stage('DockerHub Push') {
            steps {
                withCredentials([usernamePassword(credentialsId: 'dockerhub-creds',
                                                  usernameVariable: 'DOCKER_USER',
                                                  passwordVariable: 'DOCKER_PASS')]) {
                    sh '''
                        echo "$DOCKER_PASS" | docker login -u "$DOCKER_USER" --password-stdin
                        docker push "$IMAGE"
                        docker push "$DOCKERHUB_REPO:latest"
                        docker logout
                    '''
                }
            }
        }

        stage('Deploy to Kubernetes') {
            when { expression { return params.DEPLOY_TO_K8S } }
            steps {
                withCredentials([file(credentialsId: 'kubeconfig-vulnscan', variable: 'KUBECONFIG')]) {
                    sh '''
                        kubectl -n "$K8S_NS" set image deployment/scanner-deployment vuln-scanner="$IMAGE"
                        kubectl -n "$K8S_NS" rollout status deployment/scanner-deployment --timeout=180s \
                          || (kubectl -n "$K8S_NS" rollout undo deployment/scanner-deployment && exit 1)
                    '''
                }
            }
        }

        stage('Deployment Health Check') {
            when { expression { return params.DEPLOY_TO_K8S } }
            steps {
                withCredentials([file(credentialsId: 'kubeconfig-vulnscan', variable: 'KUBECONFIG')]) {
                    sh '''
                        kubectl -n "$K8S_NS" get pods -l app=vuln-scanner
                        kubectl -n "$K8S_NS" get endpoints scanner-service
                        kubectl -n "$K8S_NS" wait --for=condition=Ready pod -l app=vuln-scanner --timeout=90s
                    '''
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'pytest-report.xml,coverage.xml,bandit-report.json,trivy-report.json', allowEmptyArchive: true
            sh 'docker image prune -f || true'
        }
        success { echo "Deployed ${env.IMAGE}" }
        failure { echo "Pipeline failed at stage: ${env.STAGE_NAME}. Nothing after this stage was executed." }
    }
}
