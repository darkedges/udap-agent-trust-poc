FROM node:22-alpine AS build
WORKDIR /web
COPY web/package.json web/package-lock.json web/tsconfig.json web/index.html web/src.tsx web/style.css ./
RUN npm ci && npm run build
FROM nginx:1.27-alpine
COPY web/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /web/dist /usr/share/nginx/html
