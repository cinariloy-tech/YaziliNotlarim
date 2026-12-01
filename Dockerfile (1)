FROM node:20-alpine

WORKDIR /app

COPY server.js ./server.js
COPY index.html ./index.html
COPY pdf ./pdf

ENV PORT=10000
EXPOSE 10000

CMD ["node", "server.js"]
