FROM node:22-alpine
# nsenter (util-linux) is used to run systemctl / journalctl / docker on the host
RUN apk add --no-cache util-linux
WORKDIR /app
COPY package*.json ./
RUN npm install --omit=dev
COPY server.js ./
COPY public ./public
ENV NODE_ENV=production
EXPOSE 8080
CMD ["node", "server.js"]
