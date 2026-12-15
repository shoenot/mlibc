#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>

static _Thread_local int local = 17;
static pthread_key_t key;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static int finished;
static int ready;

static void destroy_key(void *value) {
	assert(value == &finished);
	assert(!pthread_mutex_lock(&lock));
	++finished;
	assert(!pthread_cond_signal(&changed));
	assert(!pthread_mutex_unlock(&lock));
}

static void *detached(void *arg) {
	(void)arg;
	assert(!pthread_setspecific(key, &finished));
	// Let the creator detach us while this thread is live.
	assert(!pthread_mutex_lock(&lock));
	assert(!pthread_mutex_unlock(&lock));
	return NULL;
}

static void *joined(void *arg) {
	assert(local == 17);
	local = 29;
	assert(errno == 0);
	errno = EDOM;
	assert(pthread_join(pthread_self(), NULL) == EDEADLK);
	unsigned char stack[96 * 1024];
	for (size_t i = 0; i < sizeof(stack); i += 4096)
		((volatile unsigned char *)stack)[i] = (unsigned char)i;
	pthread_exit(arg);
}

static void *blocked(void *arg) {
	(void)arg;
	assert(!pthread_mutex_lock(&lock));
	ready = 1;
	assert(!pthread_cond_signal(&changed));
	for (;;)
		assert(!pthread_cond_wait(&changed, &lock));
}

int main(int argc, char **argv) {
	(void)argv;
	pthread_t thread;
	pthread_attr_t attr;
	assert(!pthread_attr_init(&attr));
	assert(!pthread_attr_setstacksize(&attr, 192 * 1024 + 1));
	void *result = NULL;
	errno = EBUSY;
	int cookie = 42;
	assert(!pthread_create(&thread, &attr, joined, &cookie));
	assert(!pthread_join(thread, &result));
	assert(result == &cookie);
	assert(local == 17 && errno == EBUSY);

	assert(!pthread_key_create(&key, destroy_key));
	assert(!pthread_attr_setstacksize(&attr, 64 * 1024));
	for (int i = 0; i < 64; ++i) {
		assert(!pthread_mutex_lock(&lock));
		assert(!pthread_create(&thread, &attr, detached, NULL));
		assert(!pthread_detach(thread));
		while (finished != i + 1)
			assert(!pthread_cond_wait(&changed, &lock));
		assert(!pthread_mutex_unlock(&lock));
	}

	assert(!pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED));
	for (int i = 64; i < 128; ++i) {
		assert(!pthread_mutex_lock(&lock));
		assert(!pthread_create(&thread, &attr, detached, NULL));
		while (finished != i + 1)
			assert(!pthread_cond_wait(&changed, &lock));
		assert(!pthread_mutex_unlock(&lock));
	}
	assert(!pthread_key_delete(key));
	assert(!pthread_attr_destroy(&attr));

	// Returning from main must exit the process with a live worker.
	assert(!pthread_mutex_lock(&lock));
	assert(!pthread_create(&thread, NULL, blocked, NULL));
	while (!ready)
		assert(!pthread_cond_wait(&changed, &lock));
	assert(!pthread_mutex_unlock(&lock));
	return argc > 1 ? 42 : 0;
}
