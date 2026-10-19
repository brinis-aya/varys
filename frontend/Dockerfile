# --- build the React app -----------------------------------------------------
FROM node:22-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY index.html vite.config.js ./
COPY public ./public
COPY src ./src
RUN npm run build

# --- serve it with nginx over HTTPS, proxy /api to the backend -----------------
FROM nginx:1.27-alpine
RUN apk add --no-cache openssl
COPY nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY nginx/40-selfsigned-cert.sh /docker-entrypoint.d/40-selfsigned-cert.sh
RUN chmod +x /docker-entrypoint.d/40-selfsigned-cert.sh
COPY --from=build /src/dist /usr/share/nginx/html
ENV BACKEND_UPSTREAM=backend:8000 \
    HTTPS_PORT=8443 \
    SERVER_NAME=localhost
EXPOSE 80 443
