from conan import ConanFile


class CompressorRecipe(ConanFile):
    settings = "os", "compiler", "build_type", "arch"
    generators = "CMakeToolchain", "CMakeDeps"

    def requirements(self):
        #self.requires("sdl/3.2.6")
        #self.requires("boost/1.83.0")
        self.requires("openssl/3.3.2")