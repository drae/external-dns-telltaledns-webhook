# "make image" builds the binaries first. They're static, so nothing is compiled in here.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETARCH
COPY dist/webhook-linux-${TARGETARCH} /webhook
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/webhook"]
