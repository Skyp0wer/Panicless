FROM owasp/modsecurity-crs:nginx-alpine@sha256:1975f5078f8758c757e9bd5ec246a53f1583eb6199bc9f8da4003a354239abdc
# Bind the evidence version to the shipped CRS rules, not to an arbitrary HTTP field.
RUN grep -Fq 'OWASP CRS ver.4.32.0' /opt/owasp-crs/rules/REQUEST-901-INITIALIZATION.conf
COPY controls.conf /etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
COPY logging.conf.template /etc/nginx/templates/conf.d/logging.conf.template
COPY cors.conf.template /etc/nginx/templates/includes/cors.conf.template
# Load the bundled njs module in the pinned CRS image. Keep the primary
# ModSecurity template and its other access checkers in place.
USER root
RUN sed -i '1i load_module modules/ngx_http_js_module.so;\nenv MYSHOP_EXPORT_GUARD;\nenv MYSHOP_ORDER_GUARD;' /etc/nginx/templates/nginx.conf.template
COPY export.js /etc/nginx/myshop-export.js
ENV MYSHOP_EXPORT_GUARD=enforce MYSHOP_ORDER_GUARD=enforce
# The edge owns its response messages. Serve the same client as direct MyShop
# without restarting the in-memory order service for a proxy-only update.
COPY --from=storefront /shop.js /etc/nginx/myshop/shop.js
RUN echo 'location = /shop.js { root /etc/nginx/myshop; }' >> /etc/nginx/templates/includes/location_common.conf.template
RUN chmod 0644 /etc/nginx/myshop/shop.js /etc/nginx/myshop-export.js \
    /etc/nginx/templates/conf.d/logging.conf.template \
    /etc/nginx/templates/includes/cors.conf.template \
    /etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
USER nginx
