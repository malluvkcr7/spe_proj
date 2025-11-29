FROM nginx:latest

# Remove default config
RUN rm /etc/nginx/conf.d/default.conf

# Copy our custom configuration
COPY nginx.conf /etc/nginx/nginx.conf

# Create the log file and set permissions so everyone can read/write it
RUN touch /var/log/nginx/autonet.log && \
    chmod 777 /var/log/nginx/autonet.log

# Create the empty block file
RUN touch /etc/nginx/blocked_ips.conf && \
    chmod 777 /etc/nginx/blocked_ips.conf

EXPOSE 80