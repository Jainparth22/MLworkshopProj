FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY linkcheck/ linkcheck/
COPY model/ model/
# Fetch the popularity list at build time. The app also works without it.
RUN python -m linkcheck.popular || echo "popularity list not downloaded"
RUN useradd --create-home app
USER app
ENV PORT=8000
EXPOSE 8000
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT} --workers 2 'linkcheck.web:create_app()'"]
