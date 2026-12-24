FROM node:24-slim
WORKDIR /app
COPY server.js VERSION ./
USER node
EXPOSE 3000
CMD ["node", "server.js"]
