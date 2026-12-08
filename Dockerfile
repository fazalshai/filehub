FROM node:20-slim

WORKDIR /usr/src/app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY server.js ./
COPY lib ./lib
COPY models ./models

ENV NODE_ENV=production
EXPOSE 8080

CMD ["node", "server.js"]
