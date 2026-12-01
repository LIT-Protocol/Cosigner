FROM node:22-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build:action
ENV NODE_ENV=production
CMD ["npm", "start"]
