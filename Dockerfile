FROM node:24-alpine
WORKDIR /app
COPY dist/main.mjs ./main.mjs
EXPOSE 8788
CMD ["node", "/app/main.mjs"]
