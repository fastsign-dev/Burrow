// iOS wants the whole chain in every signature, all the way up to Apple's root. A .p12 usually only has your own.
#pragma once
#include <vector>

namespace burrow {

const std::vector<const char*>& appleIntermediates();   // PEM
const std::vector<const char*>& appleRoots();

} // namespace burrow
