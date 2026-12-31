FROM php:8.3-apache

# Make Apache listen on Render's dynamic $PORT
RUN sed -i 's/80/${PORT}/g' /etc/apache2/sites-available/000-default.conf /etc/apache2/ports.conf

# Copy the PHP relay into Apache's web root
COPY public/ /var/www/html/

# Ensure .php files execute and index is auth_relay.php
RUN echo "DirectoryIndex auth_relay.php index.php index.html" >> /etc/apache2/apache2.conf

EXPOSE ${PORT}