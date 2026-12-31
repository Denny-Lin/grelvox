ARG BASE
FROM ${BASE}
ARG STATE
ARG QUIET=no
ARG ROLE=web
COPY *.sh /lab/
RUN bash /lab/install.sh "$STATE" "$QUIET" "$ROLE" > /lab/install.log 2>&1 || { tail -30 /lab/install.log; exit 1; }
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
