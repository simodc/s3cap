# syntax=docker/dockerfile:1

FROM golang:1.22-alpine AS builder
WORKDIR /src

RUN apk add --no-cache ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/s3cap ./cmd/s3cap

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/s3cap /usr/local/bin/s3cap

USER 65532:65532
EXPOSE 9000 9090
ENTRYPOINT ["/usr/local/bin/s3cap"]
CMD ["serve", "--config", "/etc/s3cap/s3cap.yaml"]
