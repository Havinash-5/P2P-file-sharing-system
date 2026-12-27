CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic

client: main.cpp ../tracker/common.cpp ../tracker/common.hpp
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -pthread -I../tracker main.cpp ../tracker/common.cpp $(LDFLAGS) -o $@

.PHONY: clean
clean:
	rm -f client
