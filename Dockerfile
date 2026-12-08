FROM golang:1.27-alpine AS builder

WORKDIR /src
RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/server ./cmd/server

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app

COPY --from=builder /out/server /app/server
COPY configs /app/configs
COPY data /app/data
COPY keys /app/keys

ENV CONFIG_PATH=/app/configs/config.docker.yaml
EXPOSE 8080

ENTRYPOINT ["/app/server"]
