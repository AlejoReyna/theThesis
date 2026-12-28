FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      nmap \
      ffuf \
      curl \
      jq \
      ca-certificates \
      iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /root
