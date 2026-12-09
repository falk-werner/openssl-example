FROM ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt update && apt install -y --no-install-recommends \
    ca-certificates \
    git \
    openssh-client \
    gnupg2 \
    build-essential \
    pkg-config \
    cmake \
    libgtest-dev \
    libgmock-dev \
    valgrind \
    libssl-dev \
    openssl
